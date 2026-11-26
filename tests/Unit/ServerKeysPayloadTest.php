<?php

declare(strict_types=1);

use Wenbo\ReqResCrypto\Core\KeyPair;
use Wenbo\ReqResCrypto\Core\ServerKey;
use Wenbo\ReqResCrypto\Core\ServerKeysPayload;
use Wenbo\ReqResCrypto\Core\Signer;
use Wenbo\ReqResCrypto\Core\Exceptions\SignatureException;

function serverKeyFrom(KeyPair $kp, string $keyId = 'a1b2c3d4'): ServerKey
{
    return new ServerKey(
        keyId: $keyId,
        signSecretKey: $kp->signSecretKey,
        signPublicKey: $kp->signPublicKey,
        exchangeSecretKey: $kp->exchangeSecretKey,
        exchangePublicKey: $kp->exchangePublicKey,
    );
}

test('payload sign and verify round trip', function () {
    $current = serverKeyFrom(KeyPair::generate());
    $issuedAt = time();
    $expiresAt = $issuedAt + 3600;

    $payload = ServerKeysPayload::build($current, null, $issuedAt, $expiresAt);
    $signature = (new Signer($current->signSecretKey, $current->signPublicKey))->sign($payload);

    (new Signer('', $current->signPublicKey))->verify($payload, $signature);

    expect(strlen($signature))->toBe(SODIUM_CRYPTO_SIGN_BYTES);
});

test('payload covers pre_issued keys and timestamps', function () {
    $current = serverKeyFrom(KeyPair::generate(), 'aaaaaaaa');
    $pre = serverKeyFrom(KeyPair::generate(), 'bbbbbbbb');
    $issuedAt = 1700000000;
    $expiresAt = 1700003600;

    $a = ServerKeysPayload::build($current, null, $issuedAt, $expiresAt);
    $b = ServerKeysPayload::build($current, $pre, $issuedAt, $expiresAt);

    expect($a)->not->toBe($b);
    expect(ServerKeysPayload::build($current, $pre, $issuedAt + 1, $expiresAt))->not->toBe($b);
});

test('tampered exchange key fails verification', function () {
    $current = serverKeyFrom(KeyPair::generate());
    $issuedAt = time();
    $expiresAt = $issuedAt + 3600;

    $payload = ServerKeysPayload::build($current, null, $issuedAt, $expiresAt);
    $signature = (new Signer($current->signSecretKey, $current->signPublicKey))->sign($payload);

    // 替换交换公钥后验签必须失败
    $evil = new ServerKey(
        keyId: $current->keyId,
        signSecretKey: $current->signSecretKey,
        signPublicKey: $current->signPublicKey,
        exchangeSecretKey: $current->exchangeSecretKey,
        exchangePublicKey: sodium_crypto_box_publickey(sodium_crypto_box_keypair()),
    );
    $tampered = ServerKeysPayload::build($evil, null, $issuedAt, $expiresAt);

    expect(fn () => (new Signer('', $current->signPublicKey))->verify($tampered, $signature))
        ->toThrow(SignatureException::class);
});
