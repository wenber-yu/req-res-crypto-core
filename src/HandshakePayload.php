<?php

declare(strict_types=1);

namespace Wenbo\ReqResCrypto\Core;

use Wenbo\ReqResCrypto\Core\Exceptions\CryptoException;

/**
 * 握手下发内容的规范化待签字节（sig_version = 3）。
 *
 * 二进制结构（与 JS 端 src/payload.ts 保持一致）：
 *   MAGIC(24) || 0x00 || sig_version(1)
 *   || u8 session_id_len || session_id(16)
 *   || u8 key_id_len || key_id
 *   || server_ephemeral_public_key(32)
 *   || issued_at(8, LE) || expires_at(8, LE)
 */
final class HandshakePayload
{
    public const SIG_VERSION = 3;

    public const MAGIC = 'req-res-crypto:handshake';

    private const SESSION_ID_LEN = 16;

    private const PUBKEY_LEN = SODIUM_CRYPTO_KX_PUBLICKEYBYTES; // 32

    public static function build(
        string $sessionId,
        string $keyId,
        string $serverEphemeralPublicKey,
        int $issuedAt,
        int $expiresAt,
        int $sigVersion = self::SIG_VERSION,
    ): string {
        if (strlen($sessionId) !== self::SESSION_ID_LEN) {
            throw new CryptoException(sprintf('session_id 必须是 %d 字节', self::SESSION_ID_LEN));
        }

        if (strlen($serverEphemeralPublicKey) !== self::PUBKEY_LEN) {
            throw new CryptoException(sprintf('server_ephemeral_public_key 必须是 %d 字节', self::PUBKEY_LEN));
        }

        if ($sigVersion < 0 || $sigVersion > 255) {
            throw new CryptoException('sig_version 超出范围');
        }

        return self::MAGIC
            ."\x00"
            .chr($sigVersion)
            .chr(strlen($sessionId)).$sessionId
            .self::encodeString($keyId)
            .$serverEphemeralPublicKey
            .pack('P', $issuedAt)
            .pack('P', $expiresAt);
    }

    private static function encodeString(string $value): string
    {
        if (strlen($value) > 255) {
            throw new CryptoException('key_id 过长');
        }

        return chr(strlen($value)).$value;
    }
}
