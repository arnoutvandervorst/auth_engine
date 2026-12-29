import 'package:auth_engine/auth_engine.dart';
import 'package:firebase_auth/firebase_auth.dart';
import 'package:flutter_test/flutter_test.dart';

class _Credential implements UserCredential {
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

/// The web plugin has neither linkWithProvider nor signInWithProvider: both
/// throw UnimplementedError there.
class _Guest implements User {
  final List<String> calls;
  final bool web;
  _Guest(this.calls, {required this.web});

  @override
  bool get isAnonymous => true;

  @override
  Future<UserCredential> linkWithProvider(AuthProvider provider) async {
    if (web) throw UnimplementedError();
    calls.add('link');
    return _Credential();
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

class _Auth implements FirebaseAuth {
  final calls = <String>[];
  final bool web;
  final bool guest;
  _Auth({required this.web, required this.guest});

  @override
  User? get currentUser => guest ? _Guest(calls, web: web) : null;

  @override
  Future<UserCredential> signInWithPopup(AuthProvider provider) async {
    if (!web) throw UnimplementedError();
    calls.add('popup');
    return _Credential();
  }

  @override
  Future<UserCredential> signInWithProvider(AuthProvider provider) async {
    if (web) throw UnimplementedError();
    calls.add('provider');
    return _Credential();
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  for (final (web, guest, expected) in [
    (true, false, 'popup'),
    (true, true, 'popup'),
    (false, false, 'provider'),
    (false, true, 'link'),
  ]) {
    test('Apple on ${web ? 'the web' : 'a phone'}, ${guest ? 'as a guest' : 'signed out'}: $expected', () async {
      final auth = _Auth(web: web, guest: guest);
      await FirebaseAuthService.signInOrUpgradeWithProvider(auth, AppleAuthProvider(), web: web);
      expect(auth.calls, [expected]);
    });
  }
}
