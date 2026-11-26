<?php

declare(strict_types=1);

namespace Wenbo\ReqResCrypto\Core;

use SodiumException;
use Wenbo\ReqResCrypto\Core\Exceptions\CryptoException;

/**
 * v3 会话模式的密钥派生。
 *
 * 请求与响应使用不同的域分隔符，避免同一对临时密钥协商出的密钥被跨方向复用。
 * 派生结果 = BLAKE2b-256(shared || domain || header)，其中 header 同时作为 AEAD 的 AAD。
 */
final readonly class KeyDerivation
{
    public const REQUEST_DOMAIN = 'req-res-crypto:v3:request';

    public const RESPONSE_DOMAIN = 'req-res-crypto:v3:response';

    private const KEY_LEN = 32;

    /**
     * @throws CryptoException
     */
    public function derive(string $sharedKey, string $domain, string $header): string
    {
        try {
            return sodium_crypto_generichash($sharedKey.$domain.$header, '', self::KEY_LEN);
        } catch (SodiumException $e) {
            throw new CryptoException('密钥派生失败: '.$e->getMessage(), 0, $e);
        }
    }
}
