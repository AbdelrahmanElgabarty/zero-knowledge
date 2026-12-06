# M2-39: why any 3 shares determine s, and why 2 shares reveal nothing

> Milestone 2, Be ready to explain: "Why any 3 shares determine s, and why 2 shares reveal nothing about it."

## The setup (from the handout)

The founder picks the secret `s` and two random numbers `a_1`, `a_2` in `Z_q`, and defines

```
f(x) = s + a_1·x + a_2·x²  (mod q)
```

Member `Mi` gets the share `s_i = f(i)`. The secret is the value at zero: `s = f(0)`.
The polynomial has degree `t - 1 = 2`. Because `q` is prime, every number except 0 has an inverse mod `q`, so we can divide.

## Why any 3 shares determine s

`f` has three unknowns: `s`, `a_1`, `a_2`. Each share is one equation in them. Three members `i, j, k` give three equations:

```
s + a_1·i + a_2·i² = s_i
s + a_1·j + a_2·j² = s_j
s + a_1·k + a_2·k² = s_k     (mod q)
```

Three equations, three unknowns. The indices are different and smaller than `q`, so the
equations are independent: their determinant is `(j-i)(k-i)(k-j)`, which is not 0 mod `q`.
So there is **exactly one** solution, which means exactly one polynomial and exactly one `s`.

We do not even need `a_1` and `a_2`. Lagrange interpolation gives `s = f(0)` directly:

```
s = λ_i·s_i + λ_j·s_j + λ_k·s_k (mod q),  with  λ_i = ∏ over the others m of  m / (m - i)
```

This is the same `λ_i` the server uses in step 6. There it does it "in the exponent":
`D = ∏ d_i^(λ_i) = c_1^(Σ λ_i·s_i) = c_1^s`. So the server gets `c_1^s`, and from it `m`,
without anyone ever computing `s` itself.

**Any** 3 members work, because any 3 different indices give independent equations.
That is why the vault opens with M1, M3, M5 and also with M2, M4, M5.

## Why 2 shares reveal nothing

With two shares, say from `Mi` and `Mj`, there are only two equations for three unknowns.
Take **any** value `s'` you like as a guess for the secret. Then the three points
`(0, s')`, `(i, s_i)`, `(j, s_j)` again give three independent equations, so exactly one
polynomial of degree 2 passes through them.

So **every** possible `s'` in `Z_q` fits the two shares, each with exactly one choice of
`a_1, a_2`. The founder picked `a_1` and `a_2` uniformly at random, so all these polynomials
were equally likely. The two shares therefore make no value of `s` more likely than any
other: the chance of guessing `s` is still `1/q`, the same as with no shares at all.
Two shares give no information, not even partial information about `s`.

Note that this is not "hard to compute": even with unlimited computing power, two
shares do not determine `s`. It is information-theoretic, not computational.

## A small example (toy numbers, q = 11)

Take `f(x) = 7 + 3x + 5x² mod 11`, so `s = 7`. The shares are
`s_1 = 4, s_2 = 0, s_3 = 6, s_4 = 0, s_5 = 4`.

- **3 shares:** from `{1, 2, 3}`, `λ = 3, 8, 1` and `3·4 + 8·0 + 1·6 = 18 = 7`.
  From `{2, 4, 5}`, `λ = 7, 6, 10` and again `s = 7`. From `{1, 3, 5}`, again `7`.
- **2 shares:** `s_1 = 4, s_2 = 0`. Every guess `s' = 0, 1, ..., 10` fits exactly one
  polynomial, for example
  `s' = 0`: `0 + 8x + 7x²`; `s' = 7`: `7 + 3x + 5x²`; `s' = 10`: `10 + 4x + 1x²`.
  All three give `f(1) = 4` and `f(2) = 0`. Nothing points to 7.

(Checked by trying every value: each of the 11 guesses has exactly one polynomial.)

## In general: t of n

With threshold `t` the polynomial has degree `t - 1`, so it has `t` unknowns:
any `t` shares determine it, and `t - 1` shares leave every `s` possible.
This is why the examiner can ask for 2-of-4 or 4-of-5.

## One caveat about our system

Shamir's scheme alone hides `s` perfectly. But our founder also publishes the commitments
`C_0 = g^s`, `C_1 = g^(a_1)`, `C_2 = g^(a_2)` so members can check their shares. With
those public, someone with two shares still cannot find `s` unless they can compute discrete
logarithms in the group (RFC 3526 group 14, 2048 bits). So in our system the two-share
case is secure **computationally** (discrete log is hard), not information-theoretically.
The commitments are the price of being able to check the shares.

## To say aloud (about 30 seconds)

> "f is a degree-2 polynomial, so it has three unknowns: s, a_1 and a_2. Every share is one
> equation. Three shares give three independent equations, so there is exactly one polynomial,
> and s is f(0); Lagrange gives it as a weighted sum of the shares. With two shares, pick any
> value for s: together with the two shares that is three points, so exactly one polynomial
> fits. Every s fits equally well, and a_1, a_2 were random, so two shares say nothing about s.
> In our system the public commitments mean this rests on discrete log being hard."
