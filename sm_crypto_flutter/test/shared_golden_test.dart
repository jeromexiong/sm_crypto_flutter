import 'package:sm_crypto_flutter/sm_crypto_flutter.dart';
import 'package:test/test.dart';

/// 与 sm-core / gmssl-fast 共享的冻结 golden 向量。
void main() {
  const privateKey =
      'fef1cd14d44d8a57afa854312a2fb11155638a9d6444d8a35db0e75cf4949246';
  const publicKey =
      '046574bf3f968a9fc217ce48f65543c64be1a6a8dc8325ffed3125e425fb09626'
      'b3996ca6e16bc109c3e43a1133a2c16485f4f67dd0d8dded6b837f4e9dca2ea21';
  const message = 'fastapiadmin-国密契约';
  const ciphertext =
      '5e2ad5aa14c202bcb8653d1edcb4c13a89a7c959a50d6056679ccc8229b69ce0'
      '4cd1df4597e9bdfb05007785a514af83a70f09a66767784522b18da00fe9a75a'
      'f2262f8d9d6b18a303953eb121947f8540dbeef01003e6dc09f9aa6850929245'
      'a6b8b306e770b524180f61aebfb1e2c151918747d7a401c8a6';
  const signature =
      '6512c757cb3e105aac6e6d9ca66f9d9b9badaba2eb45ec04768df6be2ed37e0e'
      '45619e22909951cc909fbe8e5ca2acc47b22a44b35e99856e8e4f3daf947e6ce';
  const sm4Key = '0123456789abcdeffedcba9876543210';
  const sm4Block = <int>[
    0x01,
    0x23,
    0x45,
    0x67,
    0x89,
    0xab,
    0xcd,
    0xef,
    0xfe,
    0xdc,
    0xba,
    0x98,
    0x76,
    0x54,
    0x32,
    0x10,
  ];

  group('shared golden vectors (sm-core / gmssl-fast)', () {
    test('SM2 decrypts golden C1C3C2 ciphertext', () {
      expect(SM2.doDecrypt(ciphertext, privateKey), message);
    });

    test('SM2 verifies golden raw r||s signature', () {
      expect(SM2.doVerifySignature(message, signature, publicKey), isTrue);
    });

    test('SM3 matches GM/T 0004 abc vector', () {
      expect(
        SM3.hash('abc'),
        '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0',
      );
    });

    test('SM4 ECB block matches GM/T 0002 vector', () {
      expect(
        SM4.encrypt(sm4Block, sm4Key, padding: 'none'),
        '681edf34d206965e86b3e94f536e4246',
      );
    });
  });
}
