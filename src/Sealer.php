<?php

declare(strict_types=1);

namespace Wenbo\ReqResCrypto\Core;

use SensitiveParameter;
use Wenbo\ReqResCrypto\Core\Exceptions\CryptoException;

/**
 * AEAD 加密器，将己方 X25519 公钥嵌入 wire，接收方直接读取做 ECDH。
 */
final readonly class Sealer implements SealerInterface
{
    /**
     * Wire format 常量。
     */
    private const VERSION = 2;

    private const EXCHANGE_PUBKEY_LEN = SODIUM_CRYPTO_KX_PUBLICKEYBYTES; // 32
    private const TIMESTAMP_LEN = 8;

    public function __construct(
        private KeyExchange $keyExchange,
        private SerializerInterface $serializer,
    ) {
    }

    /**
     * AEAD 加密，己方交换公钥嵌入 wire。
     *
     * Wire format: version(1) || exchange_pubkey(32) || timestamp(8) || nonce(24) || ciphertext
     *
     * 前 41 字节 header 作为 AAD 参与认证，解密方无法篡改 version / 公钥 / 时间戳。
     *
     * @param string $exchangePublicKey    己方 X25519 交换公钥（64 字符 hex）
     * @param string $exchangeSecretKey    己方 X25519 交换私钥
     * @param string $theirExchangePubKey  对方 X25519 交换公钥
     * @param mixed  $plaintext            任意可序列化数据
     *
     * @return string 二进制 wire format
     *
     * @throws CryptoException
     */
    public function seal(
        string $exchangePublicKey,
        #[SensitiveParameter] string $exchangeSecretKey,
        string $theirExchangePubKey,
        mixed $plaintext,
    ): string {
        if (strlen($exchangePublicKey) !== 64 || ! ctype_xdigit($exchangePublicKey)) {
            throw new CryptoException('exchangePublicKey 必须是 64 字符 hex');
        }

        $exchangePublicKeyBin = hex2bin($exchangePublicKey);
        if ($exchangePublicKeyBin === false || strlen($exchangePublicKeyBin) !== self::EXCHANGE_PUBKEY_LEN) {
            throw new CryptoException('exchangePublicKey 解码失败');
        }

        $sharedKey = $this->keyExchange->computeSharedKey($exchangeSecretKey, $theirExchangePubKey);
        $encrypter = new Encrypter($sharedKey);

        $payload = $this->serializer->serialize($plaintext);

        $header = pack('C', self::VERSION)
            . $exchangePublicKeyBin
            . pack('P', time());

        $body = $encrypter->encrypt($payload, $header);

        return $header . $body;
    }
}
