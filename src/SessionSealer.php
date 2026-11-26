<?php

declare(strict_types=1);

namespace Wenbo\ReqResCrypto\Core;

use SensitiveParameter;
use SodiumException;
use Wenbo\ReqResCrypto\Core\Exceptions\CryptoException;

/**
 * v3 会话模式的加密器（服务端响应 + 测试/客户端参考实现）。
 *
 * 请求 wire: version(1) || session_id(16) || client_eph_pub(32) || timestamp(8) || nonce(24) || ciphertext
 * 响应 wire: version(1) || session_id(16) || timestamp(8) || nonce(24) || ciphertext
 */
final readonly class SessionSealer
{
    private const VERSION = 3;

    private const SESSION_ID_LEN = 16;

    private const PUBKEY_LEN = SODIUM_CRYPTO_KX_PUBLICKEYBYTES; // 32

    private const TIMESTAMP_LEN = 8;

    public function __construct(
        private KeyDerivation $keyDerivation,
        private SerializerInterface $serializer,
    ) {}

    /**
     * 服务端加密响应。
     *
     * @param string $serverEphemeralSecretKey  服务端临时 X25519 私钥（来自 SessionStore）
     * @param string $clientEphemeralPublicKey  客户端临时 X25519 公钥（来自请求 wire）
     * @param string $sessionId                 会话 ID（二进制 16 字节）
     *
     * @throws CryptoException
     */
    public function sealResponse(
        #[SensitiveParameter] string $serverEphemeralSecretKey,
        string $clientEphemeralPublicKey,
        string $sessionId,
        mixed $plaintext,
    ): string {
        $this->assertSessionId($sessionId);
        $this->assertPubKey($clientEphemeralPublicKey, 'client_ephemeral_public_key');

        $header = chr(self::VERSION).$sessionId.pack('P', time());
        $shared = $this->sharedKey($serverEphemeralSecretKey, $clientEphemeralPublicKey);
        $key = $this->keyDerivation->derive($shared, KeyDerivation::RESPONSE_DOMAIN, $header);

        $body = (new Encrypter($key))->encrypt($this->serializer->serialize($plaintext), $header);

        return $header.$body;
    }

    /**
     * 客户端加密请求（与 JS 实现逐字节一致，供测试和 PHP 客户端使用）。
     *
     * @param string $clientEphemeralSecretKey  客户端临时 X25519 私钥
     * @param string $serverEphemeralPublicKey  服务端临时 X25519 公钥
     * @param string $sessionId                 会话 ID（二进制 16 字节）
     *
     * @throws CryptoException
     */
    public function sealRequest(
        #[SensitiveParameter] string $clientEphemeralSecretKey,
        string $serverEphemeralPublicKey,
        string $sessionId,
        mixed $plaintext,
        ?int $timestamp = null,
    ): string {
        $this->assertSessionId($sessionId);
        $this->assertPubKey($serverEphemeralPublicKey, 'server_ephemeral_public_key');

        try {
            $clientPublicKey = sodium_crypto_scalarmult_base($clientEphemeralSecretKey);
        } catch (SodiumException $e) {
            throw new CryptoException('客户端临时公钥计算失败: '.$e->getMessage(), 0, $e);
        }

        $header = chr(self::VERSION)
            .$sessionId
            .$clientPublicKey
            .pack('P', $timestamp ?? time());

        $shared = $this->sharedKey($clientEphemeralSecretKey, $serverEphemeralPublicKey);
        $key = $this->keyDerivation->derive($shared, KeyDerivation::REQUEST_DOMAIN, $header);

        $body = (new Encrypter($key))->encrypt($this->serializer->serialize($plaintext), $header);

        return $header.$body;
    }

    /**
     * @throws CryptoException
     */
    private function sharedKey(
        #[SensitiveParameter] string $secretKey,
        string $publicKey,
    ): string {
        try {
            return sodium_crypto_scalarmult($secretKey, $publicKey);
        } catch (SodiumException $e) {
            throw new CryptoException('密钥协商失败: '.$e->getMessage(), 0, $e);
        }
    }

    private function assertSessionId(string $sessionId): void
    {
        if (strlen($sessionId) !== self::SESSION_ID_LEN) {
            throw new CryptoException(sprintf('session_id 必须是 %d 字节', self::SESSION_ID_LEN));
        }
    }

    private function assertPubKey(string $publicKey, string $field): void
    {
        if (strlen($publicKey) !== self::PUBKEY_LEN) {
            throw new CryptoException(sprintf('%s 必须是 %d 字节', $field, self::PUBKEY_LEN));
        }
    }
}
