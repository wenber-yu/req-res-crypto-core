<?php

declare(strict_types=1);

namespace Wenbo\ReqResCrypto\Core\Exceptions;

/**
 * 会话模式异常：会话不存在、已过期或服务端未启用会话存储。
 *
 * 框架适配层可据此返回 409，客户端收到后应重新握手并重试一次。
 */
class SessionException extends CryptoException
{
    public const CODE_EXPIRED = 'REQ_RES_CRYPTO_SESSION_EXPIRED';

    public static function notFound(): self
    {
        return new self('会话不存在或已过期，请重新握手');
    }

    public static function unavailable(): self
    {
        return new self('服务端未启用会话存储');
    }
}
