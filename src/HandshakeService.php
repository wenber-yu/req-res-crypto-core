<?php

declare(strict_types=1);

namespace Wenbo\ReqResCrypto\Core;

use SodiumException;
use Wenbo\ReqResCrypto\Core\Exceptions\CryptoException;
use Wenbo\ReqResCrypto\Core\Exceptions\KeyException;
use Wenbo\ReqResCrypto\Core\Exceptions\SignatureException;

/**
 * 生成会话握手：临时 X25519 密钥对 + 签名，并把临时私钥写入 SessionStore。
 */
final readonly class HandshakeService
{
    private const SESSION_ID_LEN = 16;

    public function __construct(
        private ServerKeyProviderInterface $keyProvider,
        private SessionStoreInterface $sessionStore,
    ) {}

    /**
     * @param int $ttlSeconds 会话有效期（秒）
     *
     * @throws CryptoException|KeyException|SignatureException
     */
    public function issue(int $ttlSeconds = 600): Handshake
    {
        $current = $this->keyProvider->getCurrentKey();
        if ($current === null) {
            throw KeyException::notFound('current');
        }

        if ($current->signSecretKey === '' || $current->signPublicKey === '') {
            throw new SignatureException('握手签名需要服务端 Ed25519 签名密钥');
        }

        $ttlSeconds = max(1, $ttlSeconds);

        try {
            $sessionId = random_bytes(self::SESSION_ID_LEN);
            $keyPair = sodium_crypto_box_keypair();
            $secretKey = sodium_crypto_box_secretkey($keyPair);
            $publicKey = sodium_crypto_box_publickey($keyPair);
        } catch (SodiumException $e) {
            throw new CryptoException('握手密钥生成失败: '.$e->getMessage(), 0, $e);
        }

        $issuedAt = time();
        $expiresAt = $issuedAt + $ttlSeconds;

        $payload = HandshakePayload::build(
            $sessionId,
            $current->keyId,
            $publicKey,
            $issuedAt,
            $expiresAt,
        );

        $signature = (new Signer($current->signSecretKey, $current->signPublicKey))->sign($payload);

        $this->sessionStore->put($sessionId, $secretKey, $ttlSeconds);

        return new Handshake(
            sessionId: $sessionId,
            keyId: $current->keyId,
            serverEphemeralPublicKey: $publicKey,
            issuedAt: $issuedAt,
            expiresAt: $expiresAt,
            sigVersion: HandshakePayload::SIG_VERSION,
            signature: $signature,
        );
    }
}
