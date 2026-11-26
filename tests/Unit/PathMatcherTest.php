<?php

declare(strict_types=1);

use Wenbo\ReqResCrypto\Core\PathMatcher;

test('exact match', function () {
    expect(PathMatcher::matches('/api/health', '/api/health'))->toBeTrue();
    expect(PathMatcher::matches('/api/health2', '/api/health'))->toBeFalse();
});

test('single star matches one segment only', function () {
    expect(PathMatcher::matches('/api/v2', '/api/*'))->toBeTrue();
    expect(PathMatcher::matches('/api/v2/list', '/api/*'))->toBeFalse();
});

test('double star matches nested segments', function () {
    expect(PathMatcher::matches('/api/users/123', '/api/**'))->toBeTrue();
    expect(PathMatcher::matches('/api/v1/orders/1', '/api/v1/orders/**'))->toBeTrue();
});

test('double star does not match sibling prefix', function () {
    // 安全边界：/api/public/** 不得放行 /api/publicity/list
    expect(PathMatcher::matches('/api/publicity/list', '/api/public/**'))->toBeFalse();
    expect(PathMatcher::matches('/api/v1/ordersX/1', '/api/v1/orders/**'))->toBeFalse();
});

test('double star does not match the parent path itself', function () {
    expect(PathMatcher::matches('/api/public', '/api/public/**'))->toBeFalse();
    expect(PathMatcher::matches('/api/public/', '/api/public/**'))->toBeTrue();
});

test('matchesAny', function () {
    expect(PathMatcher::matchesAny('/health', ['/api/**', '/health']))->toBeTrue();
    expect(PathMatcher::matchesAny('/private', ['/api/**', '/health']))->toBeFalse();
});
