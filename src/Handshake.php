<?php

declare(strict_types=1);

namespace Wenbo\ReqResCrypto\Core;

/**
 * 一次握手的结果：会话 ID + 服务端临时公钥 + 签名。
 *
 * 除 session_id / 公钥 / 签名外，其余字段用于客户端判断时效。
 */
final readonly class Handshake
{
    public function __construct(
        public string $sessionId,                // 二进制 16 字节
        public string $keyId,
        public string $serverEphemeralPublicKey, // 二进制 32 字节
        public int $issuedAt,
        public int $expiresAt,
        public int $sigVersion,
        public string $signature,                // Ed25519 签名，二进制 64 字节
    ) {}

    /**
     * 转为可直接 JSON 下发的数组（二进制字段统一 hex）。
     *
     * @return array<string, int|string>
     */
    public function toArray(): array
    {
        return [
            'session_id' => bin2hex($this->sessionId),
            'key_id' => $this->keyId,
            'server_ephemeral_public_key' => bin2hex($this->serverEphemeralPublicKey),
            'issued_at' => $this->issuedAt,
            'expires_at' => $this->expiresAt,
            'sig_version' => $this->sigVersion,
            'signature' => bin2hex($this->signature),
        ];
    }
}
