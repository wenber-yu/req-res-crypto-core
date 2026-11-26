<?php

declare(strict_types=1);

namespace Wenbo\ReqResCrypto\Core;

use Wenbo\ReqResCrypto\Core\Exceptions\CryptoException;
use Wenbo\ReqResCrypto\Core\Exceptions\KeyException;
use Wenbo\ReqResCrypto\Core\Exceptions\ReplayException;
use Wenbo\ReqResCrypto\Core\Exceptions\SessionException;

final class Unsealer implements UnsealerInterface
{
    private const VERSION_2 = 2;
    private const VERSION_3 = 3;

    private const EXCHANGE_PUBKEY_LEN = SODIUM_CRYPTO_KX_PUBLICKEYBYTES; // 32
    private const SESSION_ID_LEN = 16;
    private const TIMESTAMP_LEN = 8;
    private const NONCE_LEN = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES; // 24

    /** v2 header: version(1) || exchange_pubkey(32) || timestamp(8) */
    private const V2_HEADER_LEN = 1 + self::EXCHANGE_PUBKEY_LEN + self::TIMESTAMP_LEN; // 41
    private const V2_MIN_WIRE_LEN = self::V2_HEADER_LEN + self::NONCE_LEN + 1; // 66

    /** v3 request header: version(1) || session_id(16) || client_eph_pub(32) || timestamp(8) */
    private const V3_HEADER_LEN = 1 + self::SESSION_ID_LEN + self::EXCHANGE_PUBKEY_LEN + self::TIMESTAMP_LEN; // 57
    private const V3_MIN_WIRE_LEN = self::V3_HEADER_LEN + self::NONCE_LEN + 1; // 82

    /** 默认时间容差（秒） */
    private int $timeWindow;

    /** nonce 去重记录的保留时间（秒） */
    private int $nonceTtl;

    private KeyDerivation $keyDerivation;

    public function __construct(
        private KeyExchange $keyExchange,
        private ServerKeyProviderInterface $keyProvider,
        private NonceStoreInterface $nonceStore,
        private SerializerInterface $serializer,
        int $timeWindow = 300,
        int $nonceTtl = 600,
        private ?SessionStoreInterface $sessionStore = null,
        ?KeyDerivation $keyDerivation = null,
    ) {
        $this->timeWindow = $timeWindow;
        $this->nonceTtl = $nonceTtl;
        $this->keyDerivation = $keyDerivation ?? new KeyDerivation();
    }

    /**
     * 解密请求 wire format，防重放。
     *
     * v2: version(1) || exchange_pubkey(32) || timestamp(8) || nonce(24) || ciphertext
     * v3: version(1) || session_id(16) || client_eph_pub(32) || timestamp(8) || nonce(24) || ciphertext
     *
     * header 作为 AEAD 的 AAD 参与认证，任何对 version / 公钥 / 时间戳的改写都会导致解密失败。
     *
     * @param string $wire 二进制 wire format
     *
     * @throws CryptoException|ReplayException|KeyException|SessionException
     */
    public function unseal(string $wire): Unsealed
    {
        if ($wire === '') {
            throw new CryptoException('无效的请求体: 长度不足');
        }

        return match (ord($wire[0])) {
            self::VERSION_2 => $this->unsealV2($wire),
            self::VERSION_3 => $this->unsealV3($wire),
            default => throw new CryptoException(sprintf('不支持的协议版本: %d', ord($wire[0]))),
        };
    }

    /**
     * @throws CryptoException|ReplayException|KeyException
     */
    private function unsealV2(string $wire): Unsealed
    {
        if (strlen($wire) < self::V2_MIN_WIRE_LEN) {
            throw new CryptoException('无效的请求体: 长度不足');
        }

        $header = substr($wire, 0, self::V2_HEADER_LEN);
        $clientExchangePublicKey = substr($wire, 1, self::EXCHANGE_PUBKEY_LEN);
        $timestamp = $this->readTimestamp($wire, 1 + self::EXCHANGE_PUBKEY_LEN);
        $body = substr($wire, self::V2_HEADER_LEN);

        $currentKey = $this->keyProvider->getCurrentKey();
        if ($currentKey === null) {
            throw KeyException::notFound('current');
        }

        $sharedKey = $this->keyExchange->computeSharedKey(
            $currentKey->exchangeSecretKey,
            $clientExchangePublicKey,
        );

        $payload = $this->decrypt($sharedKey, $body, $header, $timestamp);

        return new Unsealed(
            $this->serializer->unserialize($payload),
            $clientExchangePublicKey,
        );
    }

    /**
     * @throws CryptoException|ReplayException|SessionException
     */
    private function unsealV3(string $wire): Unsealed
    {
        if (strlen($wire) < self::V3_MIN_WIRE_LEN) {
            throw new CryptoException('无效的请求体: 长度不足');
        }

        $sessionId = substr($wire, 1, self::SESSION_ID_LEN);
        $clientEphemeralPublicKey = substr($wire, 1 + self::SESSION_ID_LEN, self::EXCHANGE_PUBKEY_LEN);
        $timestamp = $this->readTimestamp($wire, 1 + self::SESSION_ID_LEN + self::EXCHANGE_PUBKEY_LEN);
        $header = substr($wire, 0, self::V3_HEADER_LEN);
        $body = substr($wire, self::V3_HEADER_LEN);

        if ($this->sessionStore === null) {
            throw SessionException::unavailable();
        }

        $serverEphemeralSecretKey = $this->sessionStore->get($sessionId);
        if ($serverEphemeralSecretKey === null) {
            throw SessionException::notFound();
        }

        $sharedKey = $this->keyExchange->computeSharedKey(
            $serverEphemeralSecretKey,
            $clientEphemeralPublicKey,
        );

        $key = $this->keyDerivation->derive($sharedKey, KeyDerivation::REQUEST_DOMAIN, $header);
        $payload = $this->decrypt($key, $body, $header, $timestamp);

        return new Unsealed(
            $this->serializer->unserialize($payload),
            $clientEphemeralPublicKey,
            $sessionId,
            true,
        );
    }

    private function readTimestamp(string $wire, int $offset): int
    {
        return unpack('P', substr($wire, $offset, self::TIMESTAMP_LEN))[1];
    }

    /**
     * 解密并完成时间窗口 / nonce 校验。
     *
     * @throws CryptoException|ReplayException
     */
    private function decrypt(string $key, string $body, string $header, int $timestamp): string
    {
        // 先解密（header 作为 AAD 参与认证），成功后才信任时间戳与 nonce
        $payload = (new Encrypter($key))->decrypt($body, $header);

        $now = time();
        if ($timestamp > $now + $this->timeWindow) {
            throw ReplayException::futureTimestamp();
        }
        if ($timestamp < $now - $this->timeWindow) {
            throw ReplayException::expiredTimestamp();
        }

        // Nonce 防重放：解密成功后再写入，避免垃圾请求占用存储
        $nonce = substr($body, 0, self::NONCE_LEN);
        if (! $this->nonceStore->store($nonce, $this->nonceTtl)) {
            throw ReplayException::duplicateNonce();
        }

        return $payload;
    }
}
