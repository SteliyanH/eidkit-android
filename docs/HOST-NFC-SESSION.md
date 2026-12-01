# The host owns the reader session

Both transports named here are implemented. `NFCCardTransport` speaks to
`IsoDep` and `CCIDCardTransport` speaks USB CCID, each through a seam thin
enough that every decision above it runs on a plain JVM against a fake; what
still needs a device is listed in each transport's KDoc and is about ten lines,
none of it a decision. **No build with the current code has been proven
against a real card** — the one card it has met found a defect, since fixed but
not re-proven — which is the limitation that does stand. [`API-NAMES.md`](API-NAMES.md) is the per-type
contract.

EIDKit owns no `IsoDep`, no `NfcAdapter`, no `UsbManager` and no `Activity`. It
declares no permission and no hardware feature in its manifest — a library that
declared them would silently widen the manifest of every application depending
on it. The application obtains a live handle and hands it over.

**Why it is this way.** A reader session needs an `Activity`, a lifecycle and a
cancel button, and your application already has all three. More to the point, a
session the library owned would be the one component in it that no test could
execute against the real thing — and a component the platform makes untestable
does not belong in a library whose whole claim is that it is verified. The iOS
twin documents the same shape in its own `docs/HOST-NFC-SESSION.md`, with an
`NFCTagReaderSessionDelegate` where this one has an `NfcAdapter.ReaderCallback`.

## The shape

```kotlin
class ScanActivity : AppCompatActivity(), NfcAdapter.ReaderCallback {

    override fun onTagDiscovered(tag: Tag) {
        val isoDep = IsoDep.get(tag)
        if (isoDep == null) {
            finish(TransportError.UnsupportedCard)
            return
        }
        try {
            isoDep.connect()
        } catch (e: IOException) {
            finish(TransportError.ConnectionLost)
            return
        }

        val reader = EIDReader(profile, DirectCardConnection(NFCCardTransport(isoDep)))
        // ... run the operation in a coroutine you can cancel, then:
        //     isoDep.close(); adapter.disableReaderMode(this)
    }
}
```

The transport's construction is the only line that differs from iOS.

## What the host is responsible for

Identical to iOS, and stated in the same words on purpose.

| Responsibility | Note |
|---|---|
| exactly one card | more than one, or a card that does not speak ISO 7816-4, is refused WITHOUT connecting. Zero cards and two cards are the SAME error, `moreThanOneCardFound`; do not invent a third. |
| connect | and report the failure if it does not come up |
| end reader mode on error | `disableReaderMode`, and close the `IsoDep` |
| the user-cancel path | and **cancel the awaiting coroutine**; nothing else will |
| report before tearing down | **funnel every outcome through one first-wins report.** A host that reports the outcome from two places reports twice. This is the exactly-once obligation, and at this size it is eight lines. |

## One operation at a time

`DirectCardConnection` refuses a second concurrent `withTransport` with
`TransportError.SessionAlreadyInProgress`. This is library behaviour, not host
advice: `IsoDep` is single-session, and PACE, the secure-messaging send-sequence
counter and the PIN retry counter are all card-side state that two interleaved
operations corrupt — as a card fault, not as a programming error.

## Progress on your own UI — and the two ways to get it

`CardSessionStatus` has exactly two cases: `EstablishingSecureChannel` and
`Running(operation)`. `EIDReader` hands them to `CardConnection.report` as the
operation proceeds. It is a closed set of states rather than strings because the
library does not own your language.

There is no `waitingForCard`, no `connected`, no `writingCard`, no `success` and
no `failed`. You own the UI, so you already know when you are waiting for a card
and when one connected; and the outcome of an operation is the value it returns
or the exception it throws.

How you RECEIVE them depends on which of two things you want, and the choice is
not obvious from the type.

### 1. The snapshot, if you only want them afterwards

`DirectCardConnection.report` does exactly one thing: it appends to a list.
Nothing is emitted, nothing is called back, nothing is observable. You read the
whole list afterwards:

```kotlin
val connection = DirectCardConnection(NFCCardTransport(isoDep))
val reader = EIDReader(profile, connection)
val signed = reader.signChallenge(challenge = c, pin = pin, keyType = CardKeyType.rsa)
println(connection.statuses)   // [EstablishingSecureChannel, Running("signChallenge")]
```

`statuses` is a **snapshot**, oldest first, copied out under the connection's
lock — so reading it from the main thread while the operation runs on
`Dispatchers.IO` is safe, and what you get back never mutates underneath you.
**That is also its limit: it is a copy, so it will not tell you when the next
one arrives.** Polling it for live progress is the wrong tool; the next section
is the right one.

### 2. Delegation, if you want progress LIVE

For a progress indicator that updates as the operation proceeds, implement
`CardConnection` yourself, forward `withTransport` to a `DirectCardConnection`
you own, and do whatever you like in `report`:

```kotlin
/** Reports progress live and delegates everything else. */
class ReportingConnection(
    transport: CardTransport,
    private val onStatus: (CardSessionStatus) -> Unit,
) : CardConnection {

    private val base = DirectCardConnection(transport)

    /** The base's snapshot still works; adding live progress does not give it up. */
    val statuses: List<CardSessionStatus> get() = base.statuses

    // FORWARDED, NOT REIMPLEMENTED. See the warning below.
    override suspend fun <T> withTransport(body: suspend (CardTransport) -> T): T =
        base.withTransport(body)


    override fun report(status: CardSessionStatus) {
        base.report(status)   // keep the snapshot working too
        onStatus(status)      // and report it live
    }
}
```

This class is compiled and exercised by this repository's own suite
(`ThreadSafetyContractTest`), so it cannot rot against the API it is written to,
and the refusal below is asserted rather than promised.

`report` may arrive on whichever thread runs the operation, so **hop to the main
thread before touching a view:**

```kotlin
val connection = ReportingConnection(NFCCardTransport(isoDep)) { status ->
    lifecycleScope.launch(Dispatchers.Main) { viewModel.status = status }
}
```

Whatever you pass as `onStatus` is called from the operation's coroutine. It
must be safe there — see the thread-safety note on `CardConnection`.

### The one thing delegation must not lose

**Forward `withTransport` to the base. Do not reimplement it.**

`DirectCardConnection.withTransport` refuses a second concurrent call with
`TransportError.SessionAlreadyInProgress`, and that refusal is not bookkeeping —
**it is what lets `CardTransport.transceive` decline to be reentrant.** A wrapper
that "delegates" by calling `body(transport)` directly, holding its own
transport and never touching the base, looks identical in every test that runs
one operation at a time and has silently deleted the refusal. Two taps then
interleave on one card: the secure-messaging send-sequence counter advances in
an order nobody chose and PIN attempts burn, and it presents as a card fault
rather than as your bug. `IsoDep` is single-session and will not save you.

The version above cannot make that mistake, because it does not own a transport
at all — the base does, and the only route to it is through the base's own
`withTransport`. **If you write this class differently, keep that property.**
Anything you add belongs in `report`, which carries no exclusion and owes none.

## What the application declares, and the trap that is NOT here

EIDKit declares no permission and no hardware feature — see
`eidkit-android/src/main/AndroidManifest.xml`, which is a comment and an empty
`<manifest/>`. The application declares:

| Declaration | Why |
|---|---|
| `android.permission.NFC` | required to call `enableReaderMode` at all |
| `<uses-feature android:name="android.hardware.nfc">` | your call whether `required` — a library must not decide it for you |
| `<uses-feature android:name="android.hardware.usb.host">` | only for the CCID path |

**THERE IS NO AID ALLOWLIST ON THIS PLATFORM, AND THIS IS WORTH SAYING BECAUSE
THE TWIN HAS ONE.** The iOS host must list every AID its profile selects in
`com.apple.developer.nfc.readersession.iso7816.select-identifiers`, that list is
baked into the binary at build time, and an AID missing from it makes CoreNFC
deliver the tag as a non-ISO-7816 tag — which surfaces as
`TransportError.UnsupportedCard` from the host's own tag-match guard,
indistinguishable from a genuinely foreign card. The iOS document names that
symptom at length because it costs an afternoon.

**None of it applies here.** Reader mode takes technology flags, not
identifiers; `IsoDep.get(tag)` either returns a handle or returns null, and the
SELECT is a command your profile sends, over a channel you already have. AID
filters on Android are a HOST CARD EMULATION mechanism — they say which AIDs
your app answers as a card — and have nothing to do with reading one. **Do not
go looking for the iOS entitlement's counterpart; there is not one, and a
developer porting a host between the platforms should be told that rather than
left to search.**

There is no manifest permission for the USB device itself: access is a RUN-TIME
grant, obtained per device through `UsbManager.requestPermission` and a
`PendingIntent` your application owns.

The omission that DOES bite here is the NFC permission, and it fails loudly:
the call into `NfcAdapter` throws `SecurityException` naming
`android.permission.NFC`. Nothing about it is ambiguous and nothing about it
reaches this library — which is the whole difference from the iOS trap, where
the symptom arrives dressed as a library error about the card.

## Where the library's own arguments live

Two decisions this document depends on are argued in the source rather than
here. If you go looking for either, look there:

- **Why `EIDReader` has no `recordTranscripts` flag and no transcript
  accessor**, and why re-adding one is not the fix it looks like:
  `eidkit-core/src/main/kotlin/io/github/steliyanh/eidkit/operations/EIDReader.kt`.
  The recorder sits ABOVE secure messaging, so the flag captured the PIN and the
  new PIN in the clear while exposing no accessor to read them. A host that
  genuinely wants a transcript builds `CardSession(profile, transport,
  recording = true)` itself and holds the chain.
- **What `OperationContext` promises across a thread**, which is narrower than
  the iOS twin's and is not the same sentence:
  `eidkit-core/src/main/kotlin/io/github/steliyanh/eidkit/profile/StepInterpreter.kt`.
  Safe to hand off across a happens-before edge; never safe to share. The
  context you pass to `EIDReader.run` is NOT written by the library at all:
  `run` snapshots it, works on the copy and returns it, so your results are in
  the RETURN VALUE and your own object holds only what you seeded it with. Why
  this platform returns where the twin takes `inout` — and why the two must not
  be made to match — is argued in the KDoc on `run` in
  `eidkit-core/src/main/kotlin/io/github/steliyanh/eidkit/operations/EIDReader.kt`.

## The USB CCID path

Same rule. The application runs the `UsbManager` permission flow, claims the
interface, and hands `CCIDCardTransport` a connection that is already open.
`DirectCardConnection` and `EIDReader` above it are unchanged — no layer above
the transport asks which kind of reader is attached.
