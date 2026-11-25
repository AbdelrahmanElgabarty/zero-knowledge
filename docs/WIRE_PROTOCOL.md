# Post-handshake wire protocol (A's contract, for B's `member.py`)

The spec defines the cryptographic payloads (what `R`, `z`, `e`, a signed
request look like) but not the JSON envelope carrying them over the
encrypted channel. This is that envelope — `member.py` must match it
exactly or `server.py`'s `handle_op_loop` won't recognize the messages.

Every message is a JSON object, `json.dumps(msg, separators=(",",":"))`,
encrypted as one `SecureChannel.encrypt()` frame, sent with
`framing.send_bytes`. No canonical-JSON requirement on the envelope itself
— only on the signed/hashed sub-values inside it (certs, requests, ballots).

## Registration (once per member)

```
member  -> {"op": "register", "X_M": <int>}
server  -> {"op": "register-result", "ok": <bool>}
```

## Interactive login

```
member  -> {"op": "login-interactive", "R": <hex>}
server  -> {"op": "login-challenge", "e": <hex>}
member  -> {"op": "login-proof", "z": <hex>}
server  -> {"op": "login-result", "ok": <bool>}
```

**`R` is committed in `login-interactive` and not resent.** The server
stores it and uses that stored value for the `g^z = R * X_M^e` check —
`login-proof` cannot resupply a different `R`. This is load-bearing:
minting `e` before `R` is committed breaks Schnorr soundness entirely —
an attacker who only knows the public `X_M` can pick any `z`, then compute
`R = g^z * X_M^-e` *after* seeing `e`, and the check passes with zero
knowledge of the member's secret. An earlier version of this server
sent `e` without reading the client's `R` at all and had exactly this
hole; fixed, don't reintroduce it.

## Non-interactive login

```
member  -> {"op": "login-noninteractive-start"}
server  -> {"op": "login-nonce", "N": <hex>}
member  -> {"op": "login-noninteractive-proof", "R": <hex>, "z": <hex>}
server  -> {"op": "login-result", "ok": <bool>}
```

## Signed request

The request itself is `treasury.requests.sign_request()`'s output dict
(`{"group","name","seq","op","body","sig"}`) nested under `"request"` —
its own `"op"` field (e.g. `"spend"`) is distinct from the envelope's
`"op"`:

```
member  -> {"op": "request", "request": {...sign_request() output...}}
server  -> {"op": "request-result", "ok": <bool>}
```

A request is only accepted if the connection has already logged in
successfully (`login-result: {"ok": true}` on some prior message).

## Errors

Anything with an unrecognized `"op"` gets `{"op": "error", "message": ...}`
back, connection stays open. A failed signature, bad nonce-counter, or
closed socket closes the connection outright — no error message, the
client sees EOF.
