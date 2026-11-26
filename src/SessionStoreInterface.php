<?php

declare(strict_types=1);

namespace Wenbo\ReqResCrypto\Core;

use SensitiveParameter;

/**
 * 会话级临时私钥存储。
 *
 * 握手时服务端生成一次性 X25519 密钥对，只把公钥下发给客户端，
 * 私钥按 session_id 保存在这里，TTL 到期自动删除，从而实现双向前向保密。
 */
interface SessionStoreInterface
{
    /**
     * 保存会话临时私钥。
     *
     * @param string $sessionId                 会话 ID（二进制，16 字节）
     * @param string $serverEphemeralSecretKey  服务端临时 X25519 私钥（二进制，32 字节）
     * @param int    $ttlSeconds                存活时间（秒）
     */
    public function put(
        string $sessionId,
        #[SensitiveParameter] string $serverEphemeralSecretKey,
        int $ttlSeconds,
    ): void;

    /**
     * 读取会话临时私钥；不存在或已过期时返回 null。
     *
     * @param string $sessionId 会话 ID（二进制，16 字节）
     */
    public function get(string $sessionId): ?string;

    /**
     * 立即删除会话（握手失败或主动失效时使用）。
     */
    public function forget(string $sessionId): void;
}
