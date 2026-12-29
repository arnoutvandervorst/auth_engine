import 'dart:async';

import 'package:auth_engine/auth_engine.dart';
import 'package:auth_engine/testing.dart';
import 'package:flutter_test/flutter_test.dart';

/// Profile loads that go wrong. `testWidgets` for its fake clock.
void main() {
  const uid = 'user-1';
  const active = Profile(uid: uid, stage: AccountStage.active);
  late FakeIdentity identity;
  late FakeProfiles profiles;
  late AuthEngine engine;

  //* Called inside each test: the listeners must be made in the fake clock's zone.
  //* For the same reason `dispose` is not awaited: it completes outside that zone.
  void start() {
    identity = FakeIdentity();
    profiles = FakeProfiles();
    engine = AuthEngine(identity: identity, profiles: profiles)..start();
  }

  testWidgets('a profile the stream delivered survives the last fetch failing', (tester) async {
    start();
    profiles.fetchError = const AuthFlowException(AuthIssue.network);
    identity.emit(const AccountSession(uid: uid));
    await tester.pump(const Duration(seconds: 1));
    profiles.holdFetch = Completer<void>();
    await tester.pump(const Duration(seconds: 1));
    expect(profiles.fetched, hasLength(3), reason: 'the last attempt is in flight');
    profiles.push(active);
    await tester.pump();
    profiles.holdFetch!.complete();
    await tester.pump();
    expect(engine.status.gate, AuthGate.ready);
    unawaited(engine.dispose());
  });

  testWidgets('an account without a document fails after a wait; a late document still lands', (tester) async {
    start();
    identity.emit(const AccountSession(uid: uid));
    await tester.pump(const Duration(seconds: 5));
    expect(engine.status.gate, AuthGate.loading);
    await tester.pump(const Duration(seconds: 10));
    expect(engine.status.gate, AuthGate.failed);

    engine.retry();
    await tester.pump(const Duration(seconds: 5));
    expect(engine.status.gate, AuthGate.loading, reason: 'a retry gets its own full wait');
    await tester.pump(const Duration(seconds: 10));
    expect(engine.status.gate, AuthGate.failed);

    profiles.push(active);
    await tester.pump();
    expect(engine.status.gate, AuthGate.ready);
    unawaited(engine.dispose());
  });

  testWidgets('a sign-up still writing its document is not cut off', (tester) async {
    start();
    final writing = Completer<void>();
    unawaited(engine.runFlow(() async {
      identity.emit(const AccountSession(uid: uid));
      await writing.future;
    }));
    await tester.pump();
    await tester.pump(const Duration(seconds: 20));
    expect(engine.status.gate, AuthGate.loading);
    writing.complete();
    await tester.pump(const Duration(seconds: 15));
    expect(engine.status.gate, AuthGate.failed, reason: 'the flow ended and nothing came');
    unawaited(engine.dispose());
  });

  testWidgets('leaving the session ends the wait', (tester) async {
    start();
    identity.emit(const AccountSession(uid: uid));
    await tester.pump(const Duration(seconds: 5));
    identity.emit(const GuestSession(uid: 'guest-9'));
    await tester.pump(const Duration(seconds: 20));
    expect(engine.status.gate, AuthGate.anonymous);
    unawaited(engine.dispose());
  });
}
