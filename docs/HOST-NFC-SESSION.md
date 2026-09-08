# The host owns the reader session

Both transports named here are implemented. `NFCCardTransport` speaks to
`IsoDep` and `CCIDCardTransport` speaks USB CCID, each through a seam thin
enough that every decision above it runs on a plain JVM against a fake; what
still needs a device is listed in each transport's KDoc and is about ten lines,
none of it a decision. **No real card has touched this code**, which is the
limitation that does stand. [`API-NAMES.md`](API-NAMES.md) is the per-type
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

## Progress on your own UI

`CardSessionStatus` has exactly two cases: `EstablishingSecureChannel` and
`Running(operation)`. Implement `CardConnection` yourself and turn `report` into
whatever your UI shows. It is a closed set of states rather than strings because
the library does not own your language.

`report` may arrive on whichever thread runs the operation, so **hop to the main
thread before touching a view.** `DirectCardConnection` only records what it is
given.

There is no `waitingForCard`, no `connected`, no `writingCard`, no `success` and
no `failed`. You own the UI, so you already know when you are waiting for a card
and when one connected; and the outcome of an operation is the value it returns
or the exception it throws.

## The USB CCID path

Same rule. The application runs the `UsbManager` permission flow, claims the
interface, and hands `CCIDCardTransport` a connection that is already open.
`DirectCardConnection` and `EIDReader` above it are unchanged — no layer above
the transport asks which kind of reader is attached.
