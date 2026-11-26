<?php

declare(strict_types=1);

namespace Wenbo\ReqResCrypto\Core;

/**
 * 路径模式匹配工具。
 *
 * 支持通配符：
 * - *   匹配不包含 / 的任意字符（单段）
 * - **  匹配任意字符（含 /），递归匹配多段；不匹配斜杠前的父路径
 *
 * 注意：`/api/public/**` 不会匹配 `/api/public` 本身，如需同时放行父路径请显式配置两条。
 */
final class PathMatcher
{
    /**
     * 检查路径是否匹配模式。
     *
     * @param string $path    请求路径（如 /api/users/123）
     * @param string $pattern 模式（如 /api/**, /api/*）
     */
    public static function matches(string $path, string $pattern): bool
    {
        $quoted = preg_quote($pattern, '#');
        // 先处理 **（递归多段），再处理 *（单段）
        $regex = str_replace('\*\*', '.*', $quoted);
        $regex = str_replace('\*', '[^/]*', $regex);

        return (bool) preg_match('#^' . $regex . '$#', $path);
    }

    /**
     * 检查路径是否匹配任意一个模式。
     *
     * @param string[] $patterns 模式列表
     */
    public static function matchesAny(string $path, array $patterns): bool
    {
        foreach ($patterns as $pattern) {
            if (self::matches($path, $pattern)) {
                return true;
            }
        }

        return false;
    }
}
