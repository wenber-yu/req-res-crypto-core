<?php

declare(strict_types=1);

namespace Wenbo\ReqResCrypto\Core;

use Wenbo\ReqResCrypto\Core\Exceptions\CryptoException;

/**
 * 服务端公钥下发接口的规范化待签字节（sig_version = 1）。
 *
 * 签名覆盖 key_id、签名公钥、交换公钥、时间戳以及 pre_issued 轮换公钥，
 * 防止攻击者保留合法签名但替换 exchange_public_key。
 *
 * 二进制结构（与 JS 端 src/payload.ts 保持一致）：
 *   MAGIC(26) || 0x00 || sig_version(1)
 *   || u8 key_id_len || key_id
 *   || sign_public_key(32) || exchange_public_key(32)
 *   || issued_at(8, LE) || expires_at(8, LE)
 *   || u8 pre_issued_present
 *   || [u8 pre_key_id_len || pre_key_id || pre_sign_public_key(32) || pre_exchange_public_key(32)]
 */
final class ServerKeysPayload
{
    public const SIG_VERSION = 1;

    public const MAGIC = 'req-res-crypto:server-keys';

    private const PUBKEY_LEN = SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES; // 32

    public static function build(
        ServerKey $current,
        ?ServerKey $preIssued,
        int $issuedAt,
        int $expiresAt,
        int $sigVersion = self::SIG_VERSION,
    ): string {
        if ($sigVersion < 0 || $sigVersion > 255) {
            throw new CryptoException('sig_version 超出范围');
        }

        $payload = self::MAGIC."\x00".chr($sigVersion);
        $payload .= self::encodeString($current->keyId);
        $payload .= self::encodePubKey($current->signPublicKey, 'sign_public_key');
        $payload .= self::encodePubKey($current->exchangePublicKey, 'exchange_public_key');
        $payload .= pack('P', $issuedAt);
        $payload .= pack('P', $expiresAt);

        if ($preIssued === null) {
            $payload .= "\x00";
        } else {
            $payload .= "\x01";
            $payload .= self::encodeString($preIssued->keyId);
            $payload .= self::encodePubKey($preIssued->signPublicKey, 'pre_issued.sign_public_key');
            $payload .= self::encodePubKey($preIssued->exchangePublicKey, 'pre_issued.exchange_public_key');
        }

        return $payload;
    }

    private static function encodeString(string $value): string
    {
        if (strlen($value) > 255) {
            throw new CryptoException('key_id 过长');
        }

        return chr(strlen($value)).$value;
    }

    private static function encodePubKey(string $value, string $field): string
    {
        if (strlen($value) !== self::PUBKEY_LEN) {
            throw new CryptoException(sprintf('%s 必须是 %d 字节二进制公钥', $field, self::PUBKEY_LEN));
        }

        return $value;
    }
}
