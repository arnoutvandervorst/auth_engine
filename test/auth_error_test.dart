import 'package:auth_engine/auth_engine.dart';
import 'package:firebase_auth/firebase_auth.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('a wrong SMS code and a weak password have their own error', () {
    expect(FirebaseAuthException(code: 'invalid-verification-code').authError, AuthError.invalidVerificationCode);
    expect(FirebaseAuthException(code: 'weak-password').authError, AuthError.weakPassword);
  });
}
