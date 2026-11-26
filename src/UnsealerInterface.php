<?php

declare(strict_types=1);

namespace Wenbo\ReqResCrypto\Core;

interface UnsealerInterface
{
    /**
     * 解封 wire format 并防重放。
     *
     * 客户端 X25519 公钥嵌入 wire 中，随返回值 {@see Unsealed} 一并交出，
     * 调用方无需依赖任何实例状态即可拿到用于响应加密的公钥。
     */
    public function unseal(string $wire): Unsealed;
}
