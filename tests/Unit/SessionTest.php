<?php

declare(strict_types=1);

use Wenbo\ReqResCrypto\Core\Encrypter;
use Wenbo\ReqResCrypto\Core\HandshakePayload;
use Wenbo\ReqResCrypto\Core\HandshakeService;
use Wenbo\ReqResCrypto\Core\JsonSerializer;
use Wenbo\ReqResCrypto\Core\KeyDerivation;
use Wenbo\ReqResCrypto\Core\KeyExchange;
use Wenbo\ReqResCrypto\Core\KeyPair;
use Wenbo\ReqResCrypto\Core\NonceStoreInterface;
use Wenbo\ReqResCrypto\Core\Sealer;
use Wenbo\ReqResCrypto\Core\ServerKey;
use Wenbo\ReqResCrypto\Core\ServerKeyProviderInterface;
use Wenbo\ReqResCrypto\Core\SessionSealer;
use Wenbo\ReqResCrypto\Core\SessionStoreInterface;
use Wenbo\ReqResCrypto\Core\Signer;
use Wenbo\ReqResCrypto\Core\Unsealer;
use Wenbo\ReqResCrypto\Core\Exceptions\CryptoException;
use Wenbo\ReqResCrypto\Core\Exceptions\ReplayException;
use Wenbo\ReqResCrypto\Core\Exceptions\SessionException;

final class SessionKeyProvider implements ServerKeyProviderInterface
{
    public function __construct(private readonly KeyPair $kp) {}

    public function getCurrentKey(): ?ServerKey
    {
        return new ServerKey(
            keyId: $this->kp->keyId(),
            signSecretKey: $this->kp->signSecretKey,
            signPublicKey: $this->kp->signPublicKey,
            exchangeSecretKey: $this->kp->exchangeSecretKey,
            exchangePublicKey: $this->kp->exchangePublicKey,
        );
    }

    public function getPreIssuedKey(): ?ServerKey
    {
        return null;
    }
}

final class MemorySessionStore implements SessionStoreInterface
{
    /** @var array<string, string> */
    public array $items = [];

    public function put(string $sessionId, string $serverEphemeralSecretKey, int $ttlSeconds): void
    {
        $this->items[$sessionId] = $serverEphemeralSecretKey;
    }

    public function get(string $sessionId): ?string
    {
        return $this->items[$sessionId] ?? null;
    }

    public function forget(string $sessionId): void
    {
        unset($this->items[$sessionId]);
    }
}

final class SessionNonceStore implements NonceStoreInterface
{
    /** @var array<string, bool> */
    private array $seen = [];

    public function exists(string $nonce): bool
    {
        return isset($this->seen[$nonce]);
    }

    public function store(string $nonce, int $ttlSeconds): bool
    {
        if (isset($this->seen[$nonce])) {
            return false;
        }

        $this->seen[$nonce] = true;

        return true;
    }
}

function buildSessionContext(): array
{
    $server = KeyPair::generate();
    $provider = new SessionKeyProvider($server);
    $sessions = new MemorySessionStore();
    $handshakeService = new HandshakeService($provider, $sessions);
    $handshake = $handshakeService->issue(600);

    $unsealer = new Unsealer(
        new KeyExchange(),
        $provider,
        new SessionNonceStore(),
        new JsonSerializer(),
        300,
        600,
        $sessions,
    );

    $sealer = new SessionSealer(new KeyDerivation(), new JsonSerializer());

    return [$server, $provider, $sessions, $handshakeService, $handshake, $unsealer, $sealer];
}

test('handshake payload matches the cross-language byte vector', function () {
    $payload = HandshakePayload::build(
        str_repeat("\x0b", 16),
        '00112233',
        str_repeat("\x0c", 32),
        1700000000,
        1700000600,
    );

    expect(bin2hex($payload))->toBe(
        '7265712d7265732d63727970746f3a68616e647368616b650003100b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b'
        .'083030313132323333'
        .'0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c'
        .'00f153650000000058f3536500000000'
    );
});

test('key derivation matches the cross-language byte vector', function () {
    $kd = new KeyDerivation();
    $shared = str_repeat("\x01", 32);
    $header = chr(3).str_repeat("\x02", 16).pack('P', 1700000000);

    expect(bin2hex($kd->derive($shared, KeyDerivation::REQUEST_DOMAIN, $header)))
        ->toBe('77d566bf70a7d8b12953b7322306bc4160720397292e992fc1ef8c346ae93ee8');
    expect(bin2hex($kd->derive($shared, KeyDerivation::RESPONSE_DOMAIN, $header)))
        ->toBe('9ea8fa0105601d4fad4757b8374bff52aff41f6a7bc07e952ef86d5e4c0aa12c');
});

test('handshake response is signed by the current server key and stored', function () {
    [$server, , $sessions, , $handshake] = buildSessionContext();

    expect(strlen($handshake->sessionId))->toBe(16);
    expect(strlen($handshake->serverEphemeralPublicKey))->toBe(32);
    expect($sessions->get($handshake->sessionId))->not->toBeNull();

    $payload = HandshakePayload::build(
        $handshake->sessionId,
        $handshake->keyId,
        $handshake->serverEphemeralPublicKey,
        $handshake->issuedAt,
        $handshake->expiresAt,
    );

    (new Signer($server->signSecretKey, $server->signPublicKey))->verify($payload, $handshake->signature);

    expect($handshake->toArray()['session_id'])->toBe(bin2hex($handshake->sessionId));
});

test('v3 request and response round trip', function () {
    [, , $sessions, , $handshake, $unsealer, $sealer] = buildSessionContext();

    $client = KeyPair::generate();

    $requestWire = $sealer->sealRequest(
        $client->exchangeSecretKey,
        $handshake->serverEphemeralPublicKey,
        $handshake->sessionId,
        ['order_id' => 'ORD-1'],
    );

    $unsealed = $unsealer->unseal($requestWire);

    expect($unsealed->session)->toBeTrue();
    expect($unsealed->sessionId)->toBe($handshake->sessionId);
    expect($unsealed->clientExchangePublicKey)->toBe($client->exchangePublicKey);
    expect($unsealed->data)->toBe(['order_id' => 'ORD-1']);

    // 服务端用会话临时私钥加密响应
    $responseWire = $sealer->sealResponse(
        $sessions->get($handshake->sessionId),
        $unsealed->clientExchangePublicKey,
        $handshake->sessionId,
        ['ok' => true],
    );

    // 客户端侧解密
    $header = substr($responseWire, 0, 25);
    $shared = sodium_crypto_scalarmult($client->exchangeSecretKey, $handshake->serverEphemeralPublicKey);
    $key = (new KeyDerivation())->derive($shared, KeyDerivation::RESPONSE_DOMAIN, $header);
    $plain = (new Encrypter($key))->decrypt(substr($responseWire, 25), $header);

    expect(json_decode($plain, true))->toBe(['ok' => true]);
});

test('v3 rejects a missing or expired session', function () {
    [, , $sessions, , $handshake, $unsealer, $sealer] = buildSessionContext();
    $client = KeyPair::generate();

    $wire = $sealer->sealRequest(
        $client->exchangeSecretKey,
        $handshake->serverEphemeralPublicKey,
        $handshake->sessionId,
        ['x' => 1],
    );

    $sessions->forget($handshake->sessionId);

    expect(fn () => $unsealer->unseal($wire))->toThrow(SessionException::class);
});

test('v3 rejects tampered header', function () {
    [, , , , $handshake, $unsealer, $sealer] = buildSessionContext();
    $client = KeyPair::generate();

    $wire = $sealer->sealRequest(
        $client->exchangeSecretKey,
        $handshake->serverEphemeralPublicKey,
        $handshake->sessionId,
        ['x' => 1],
    );

    // 篡改客户端临时公钥（位于 header 内，作为 AAD 被认证）
    $wire[1 + 16] = chr(ord($wire[1 + 16]) ^ 0xFF);

    expect(fn () => $unsealer->unseal($wire))->toThrow(CryptoException::class);
});

test('v3 rejects replayed nonce', function () {
    [, , , , $handshake, $unsealer, $sealer] = buildSessionContext();
    $client = KeyPair::generate();

    $wire = $sealer->sealRequest(
        $client->exchangeSecretKey,
        $handshake->serverEphemeralPublicKey,
        $handshake->sessionId,
        ['x' => 1],
    );

    $unsealer->unseal($wire);

    expect(fn () => $unsealer->unseal($wire))->toThrow(ReplayException::class);
});

test('v2 requests still use the static exchange key', function () {
    [$server, $provider, , , , $unsealer] = buildSessionContext();
    $client = KeyPair::generate();

    $sealer = new Sealer(new KeyExchange(), new JsonSerializer());
    $wire = $sealer->seal(
        bin2hex($client->exchangePublicKey),
        $client->exchangeSecretKey,
        $server->exchangePublicKey,
        ['v2' => true],
    );

    $unsealed = $unsealer->unseal($wire);

    expect($unsealed->session)->toBeFalse();
    expect($unsealed->sessionId)->toBeNull();
    expect($unsealed->data)->toBe(['v2' => true]);
});
