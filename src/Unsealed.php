<?php

declare(strict_types=1);

namespace Wenbo\ReqResCrypto\Core;

/**
 * unseal() 的返回值：解密数据 + 本次 wire 中携带的客户端公钥。
 *
 * 把客户端公钥随返回值一起交出，避免服务端在单例 Unsealer 上保存请求态，
 * 从而支持多个协程/请求并发使用同一个 Unsealer 实例。
 *
 * v3 会话模式下同时返回 session_id，供响应中间件用同一会话加密响应；
 * 此时 clientExchangePublicKey 是客户端的临时 X25519 公钥。
 */
final readonly class Unsealed
{
    /**
     * @param mixed       $data                    解密并反序列化后的原始数据
     * @param string      $clientExchangePublicKey 客户端 X25519 公钥（二进制，32 字节）
     * @param string|null $sessionId               会话 ID（二进制 16 字节），v2 请求为 null
     * @param bool        $session                 是否来自 v3 会话模式
     */
    public function __construct(
        public mixed $data,
        public string $clientExchangePublicKey,
        public ?string $sessionId = null,
        public bool $session = false,
    ) {}
}
