<?php

declare(strict_types=1);

use Wenbo\ReqResCrypto\Core\KeyPair;
use Wenbo\ReqResCrypto\Core\KeyExchange;
use Wenbo\ReqResCrypto\Core\Sealer;
use Wenbo\ReqResCrypto\Core\Unsealer;
use Wenbo\ReqResCrypto\Core\Unsealed;
use Wenbo\ReqResCrypto\Core\JsonSerializer;
use Wenbo\ReqResCrypto\Core\ServerKey;
use Wenbo\ReqResCrypto\Core\Exceptions\CryptoException;
use Wenbo\ReqResCrypto\Core\Exceptions\ReplayException;
use Wenbo\ReqResCrypto\Core\Exceptions\KeyException;
use Wenbo\ReqResCrypto\Core\ServerKeyProviderInterface;
use Wenbo\ReqResCrypto\Core\NonceStoreInterface;

// --- 测试用桩 ---

final class InMemoryKeyProvider implements ServerKeyProviderInterface
{
    public function __construct(
        private readonly array $keys,
        private readonly ?string $currentKeyId = null,
    ) {
    }

    public function getCurrentKey(): ?ServerKey
    {
        $keyId = $this->currentKeyId ?? array_key_first($this->keys);
        if ($keyId === null || !isset($this->keys[$keyId])) {
            return null;
        }

        $k = $this->keys[$keyId];

        return new ServerKey(
            keyId: $keyId,
            signSecretKey: $k['sign_secret'] ?? '',
            signPublicKey: $k['sign'] ?? '',
            exchangeSecretKey: $k['exchange_secret'] ?? '',
            exchangePublicKey: $k['exchange'] ?? '',
        );
    }

    public function getPreIssuedKey(): ?ServerKey
    {
        return null;
    }
}

final class ArrayNonceStore implements NonceStoreInterface
{
    public array $seen = [];
    public int $storeCalls = 0;

    public function exists(string $nonce): bool
    {
        return array_key_exists($nonce, $this->seen) && $this->seen[$nonce] > time();
    }

    public function store(string $nonce, int $ttlSeconds): bool
    {
        $this->storeCalls++;
        if (array_key_exists($nonce, $this->seen) && $this->seen[$nonce] > time()) {
            return false;
        }
        $this->seen[$nonce] = time() + $ttlSeconds;
        return true;
    }
}

// --- 辅助函数 ---

function buildUnsealer(KeyPair $bob, int $timeWindow = 300, ?ArrayNonceStore $nonceStore = null): Unsealer
{
    $bobKeyId = $bob->keyId();

    return new Unsealer(
        new KeyExchange(),
        new InMemoryKeyProvider([
            // Bob 作为服务端（current key），有私钥
            $bobKeyId => [
                'sign' => $bob->signPublicKey,
                'exchange' => $bob->exchangePublicKey,
                'sign_secret' => $bob->signSecretKey,
                'exchange_secret' => $bob->exchangeSecretKey,
            ],
        ], $bobKeyId),
        $nonceStore ?? new ArrayNonceStore(),
        new JsonSerializer(),
        $timeWindow,
    );
}

/** 用指定时间戳构造一条 wire（header 作为 AAD）。 */
function sealWithTimestamp(KeyPair $from, KeyPair $to, mixed $data, int $timestamp): string
{
    $shared = sodium_crypto_scalarmult($from->exchangeSecretKey, $to->exchangePublicKey);
    $header = chr(2).$from->exchangePublicKey.pack('P', $timestamp);
    $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
    $ciphertext = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
        json_encode($data, JSON_THROW_ON_ERROR),
        $header,
        $nonce,
        $shared,
    );

    return $header.$nonce.$ciphertext;
}

// seal → unseal 完整闭环
test('seal and unseal round trip', function () {
    $alice = KeyPair::generate();
    $bob = KeyPair::generate();

    $sealer = new Sealer(
        new KeyExchange(),
        new JsonSerializer(),
    );

    $data = ['order_id' => 'ORD-12345', 'amount' => 99.99];
    $wire = $sealer->seal(bin2hex($alice->exchangePublicKey), $alice->exchangeSecretKey, $bob->exchangePublicKey, $data);

    $unsealer = buildUnsealer($bob);
    $result = $unsealer->unseal($wire);

    expect($result)->toBeInstanceOf(Unsealed::class);
    expect($result->data)->toBe($data);
});

// 公钥随返回值交出，不依赖实例状态
test('unsealer returns client exchange pubkey without instance state', function () {
    $alice = KeyPair::generate();
    $bob = KeyPair::generate();

    $sealer = new Sealer(
        new KeyExchange(),
        new JsonSerializer(),
    );

    $wire = $sealer->seal(bin2hex($alice->exchangePublicKey), $alice->exchangeSecretKey, $bob->exchangePublicKey, 'x');

    $unsealer = buildUnsealer($bob);
    $unsealed = $unsealer->unseal($wire);

    expect($unsealed->clientExchangePublicKey)->toBe($alice->exchangePublicKey);
});

// 并发：同一个 Unsealer 实例交错解密两个客户端，公钥不串号
test('unsealer is safe when reused concurrently', function () {
    $bob = KeyPair::generate();
    $alice = KeyPair::generate();
    $carol = KeyPair::generate();

    $sealer = new Sealer(new KeyExchange(), new JsonSerializer());
    $unsealer = buildUnsealer($bob);

    $wireA = $sealer->seal(bin2hex($alice->exchangePublicKey), $alice->exchangeSecretKey, $bob->exchangePublicKey, ['who' => 'alice']);
    $wireC = $sealer->seal(bin2hex($carol->exchangePublicKey), $carol->exchangeSecretKey, $bob->exchangePublicKey, ['who' => 'carol']);

    $first = $unsealer->unseal($wireA);
    $second = $unsealer->unseal($wireC);

    expect($first->clientExchangePublicKey)->toBe($alice->exchangePublicKey);
    expect($second->clientExchangePublicKey)->toBe($carol->exchangePublicKey);
});

// 对抗式：截断 wire
test('unseal rejects truncated wire', function () {
    $alice = KeyPair::generate();
    $bob = KeyPair::generate();

    $sealer = new Sealer(
        new KeyExchange(),
        new JsonSerializer(),
    );

    $wire = $sealer->seal(bin2hex($alice->exchangePublicKey), $alice->exchangeSecretKey, $bob->exchangePublicKey, 'x');
    $truncated = substr($wire, 0, 10);

    $unsealer = buildUnsealer($bob);

    expect(fn () => $unsealer->unseal($truncated))
        ->toThrow(CryptoException::class);
});

// 对抗式：篡改版本号
test('unseal rejects wrong wire version', function () {
    $alice = KeyPair::generate();
    $bob = KeyPair::generate();

    $sealer = new Sealer(
        new KeyExchange(),
        new JsonSerializer(),
    );

    $wire = $sealer->seal(bin2hex($alice->exchangePublicKey), $alice->exchangeSecretKey, $bob->exchangePublicKey, 'x');
    $wire[0] = chr(99); // 修改版本号

    $unsealer = buildUnsealer($bob);

    expect(fn () => $unsealer->unseal($wire))
        ->toThrow(CryptoException::class);
});

// 对抗式：篡改密文（AEAD 解密应失败）
test('unseal rejects tampered ciphertext', function () {
    $alice = KeyPair::generate();
    $bob = KeyPair::generate();

    $sealer = new Sealer(
        new KeyExchange(),
        new JsonSerializer(),
    );

    $wire = $sealer->seal(bin2hex($alice->exchangePublicKey), $alice->exchangeSecretKey, $bob->exchangePublicKey, 'real data');

    // 篡改密文中间字节
    $offset = 1 + 32 + 8 + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES + 1;
    if (strlen($wire) > $offset) {
        $wire[$offset] = chr(ord($wire[$offset]) ^ 0xFF);
    }

    $unsealer = buildUnsealer($bob);

    expect(fn () => $unsealer->unseal($wire))
        ->toThrow(CryptoException::class);
});

// 对抗式：篡改 timestamp（header 已进 AAD，必须解密失败）
test('unseal rejects tampered timestamp', function () {
    $alice = KeyPair::generate();
    $bob = KeyPair::generate();

    $sealer = new Sealer(new KeyExchange(), new JsonSerializer());
    $wire = $sealer->seal(bin2hex($alice->exchangePublicKey), $alice->exchangeSecretKey, $bob->exchangePublicKey, 'x');

    // timestamp 位于 1 + 32 = 33，占 8 字节
    $forged = $wire;
    $ts = pack('P', time() + 3600);
    for ($i = 0; $i < 8; $i++) {
        $forged[33 + $i] = $ts[$i];
    }

    $unsealer = buildUnsealer($bob);

    expect(fn () => $unsealer->unseal($forged))
        ->toThrow(CryptoException::class);
});

// 对抗式：重放 nonce
test('unseal rejects replayed nonce', function () {
    $alice = KeyPair::generate();
    $bob = KeyPair::generate();

    $sealer = new Sealer(
        new KeyExchange(),
        new JsonSerializer(),
    );

    $wire = $sealer->seal(bin2hex($alice->exchangePublicKey), $alice->exchangeSecretKey, $bob->exchangePublicKey, 'x');

    $unsealer = buildUnsealer($bob);
    $unsealer->unseal($wire); // 第一次成功

    expect(fn () => $unsealer->unseal($wire)) // 重放
        ->toThrow(ReplayException::class);
});

// 对抗式：过期时间戳（合法构造的 wire）
test('unseal rejects expired timestamp', function () {
    $alice = KeyPair::generate();
    $bob = KeyPair::generate();

    $wire = sealWithTimestamp($alice, $bob, 'x', time() - 3600);

    $unsealer = buildUnsealer($bob);

    expect(fn () => $unsealer->unseal($wire))
        ->toThrow(ReplayException::class);
});

// 对抗式：未来时间戳
test('unseal rejects future timestamp', function () {
    $alice = KeyPair::generate();
    $bob = KeyPair::generate();

    $wire = sealWithTimestamp($alice, $bob, 'x', time() + 3600);

    $unsealer = buildUnsealer($bob);

    expect(fn () => $unsealer->unseal($wire))
        ->toThrow(ReplayException::class);
});

// 解密失败时不得写入 nonce（防止垃圾请求占存储）
test('garbage wire does not write nonce', function () {
    $bob = KeyPair::generate();
    $nonceStore = new ArrayNonceStore();
    $unsealer = buildUnsealer($bob, 300, $nonceStore);

    $garbage = chr(2).random_bytes(60).random_bytes(24).random_bytes(48);

    expect(fn () => $unsealer->unseal($garbage))
        ->toThrow(CryptoException::class);

    expect($nonceStore->storeCalls)->toBe(0);
});

// 测试无密钥时的异常
test('unsealer throws when no server key configured', function () {
    $alice = KeyPair::generate();
    $bob = KeyPair::generate();

    $sealer = new Sealer(
        new KeyExchange(),
        new JsonSerializer(),
    );

    $wire = $sealer->seal(bin2hex($alice->exchangePublicKey), $alice->exchangeSecretKey, $bob->exchangePublicKey, 'x');

    // 用没有 key 的 provider
    $unsealer = new Unsealer(
        new KeyExchange(),
        new InMemoryKeyProvider([]),
        new ArrayNonceStore(),
        new JsonSerializer(),
    );

    expect(fn () => $unsealer->unseal($wire))
        ->toThrow(KeyException::class);
});
