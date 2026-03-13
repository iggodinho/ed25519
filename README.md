# Ed25519 Implementation

## Features

- **Key Generation**: Generates secure random private and public keys.
- **Signing**: Deterministic signature generation (EdDSA).
- **Faster Verification**: Implements Straus's Algorithm for faster individual signature verification ($S \cdot B - k \cdot A = R$).
- **Constant-Time Scalar Multiplication**: Implements a manual Montgomery Ladder to prevent timing side-channel attacks during keygen and signing.
- **Batch Verification**: Implements secure batch verification to verify multiple signatures simultaneously using `vartime_multiscalar_mul`.

## Build

```bash
cargo build --release
```

## Usage
keygen, sign, verify and batch.

1. Key Generation

Generates a new keypair.
- ```./target/release/crypto keygen <prefix>```
- ```./target/release/crypto keygen-ct <prefix>``` -> constant time
- Output: Creates <prefix>.sk (32 bytes, private key) and <prefix>.pk (32 bytes, public key).
- Example:
```bash
./target/release/crypto keygen alice
./target/release/crypto keygen-ct alice
# Generates alice.sk and alice.pk
```

2. Signing

Creates a signature for a given file using the private key.
- ```./target/release/crypto sign <prefix> <datafile> <sigfile>```
- ```./target/release/crypto sign-ct <prefix> <datafile> <sigfile>``` - constant time
- Inputs: <prefix> (to find <prefix>.sk), <datafile> (message to sign). 
- Output: <sigfile> (64 bytes raw signature).
Example:
```bash 
echo "test message" > msg.txt
./target/release/crypto sign alice msg.txt msg.sig
./target/release/crypto sign-ct alice msg.txt msg.sig
```

3. Verify (individually)

Verifies a single signature against a public key and message. (Faster Verification)
- ```./target/release/crypto verify <pkfile> <datafile> <sigfile>```
- Algorithm: Uses Straus's Algorithm (with multiexponentiation) to verify the equation $[S]B = R + [k]A$ efficiently.
- Output: Prints ACCEPT or REJECT.
- Example:
```bash
./target/release/crypto verify alice.pk msg.txt msg.sig
``` 

4. Batch Verification

Verifies a list of signatures simultaneously. 
- ```./target/release/crypto batch <batchfile>```
- Input: <batchfile> is a text file where each line contains the pkfile datafile sigfile.
- Algorithm: Checks the linear combination $\sum z_i R_i + \sum (z_i k_i) A_i - (\sum z_i S_i) B = 0$ using 128-bit random coefficients $z_i$.
- Output: Prints ACCEPT (if all signatures are valid) or REJECT (if at least one is invalid).
Example:
```bash
./target/release/crypto keygen alice
./target/release/crypto keygen bob
echo "Msg 1" > msg1.txt
echo "Msg 2" > msg2.txt
./target/release/crypto sign alice msg1.txt sig1.bin
./target/release/crypto sign bob msg2.txt sig2.bin

echo "alice.pk msg1.txt sig1.bin
bob.pk msg2.txt sig2.bin" >> batch_list.txt
./target/release/crypto batch batch_list.txt
``` 

## Thought Process

### Faster Verification

The way to check Ed25519 signatures involves the equation:
$[S]B = R + [k]A$
A simple way to check this would be:
*   Compute $[S]B$ (multiply the base point by a scalar).
*   Compute $[k]A$ (multiply the public key by a scalar).
*   Add the results and see if it equals $R$.

However, doing two separate scalar multiplications takes time. So i checked on the multiexponentiation algorithm as suggested (also called Straus's algorithm). It aims to figure out $[a]P + [b]Q$ in one go. But the verification equation can be changed to solve for the signature point $R$:

$[S]B - [k]A = R$

This works with the $[a]P + [b]Q$ setup if we set the variables this way:

*   $P = B$ (the generator point)
*   $a = S$ (the signature scalar)
*   $Q = A$ (the public key)
*   $b = -k$ (the negated hash challenge)

#### Algorithm

*   Precomputation Table: The method needs a table with all possible point combinations. I made an array called lookup with:

    *   0 (Identity)
    *   Q (which is $A$)
    *   P (which is $B$)
    *   P + Q (which is $B + A$)
*   The Loop: it goes through the scalars $S$ and $-k$ bit by bit, starting from the most important bit (255) down to 0.
*   Double: Each time, it doubles the accumulator point ($R\_{acc} = R\_{acc} + R\_{acc}$).
*   Add: Looking at the current bit of $S$ and $-k$. Together, these bits give an index $(00, 01, 10, 11)\_2$. So it takes the point from the lookup table that matches and adds it to the accumulator.

By doing this, we have the Double-and-Add thing for both points at the same time, lowering the number of curve operations compared to doing them one after the other.

### Constant Time
The scalar multiplication in the basic RFC implementation is not constant-time, leaving it vulnerable to timing side-channel attacks during key generation and signing. To address this, a Montgomery Ladder was implemented specifically for the Edwards curve.

The algorithm uses a constant sequence of operations (one Double, one Add) per bit of the scalar, regardless of whether the bit is 0 or 1. To avoid branching instructions (if/else) which leak information, subtle::Choice and conditional_assign were used to perform logical bitwise swaps. This ensures the execution time is completely independent of the private scalar.

### Batch Verification

If we want to check a list of signatures, even though using Straus's algorithm to check each one is quicker than a basic approach, it's still not great for big groups.

So, looking at the EdDSA paper and RFC 8032's section on batch verification, the main idea is that instead of checking if $Equation_1 = 0$ AND $Equation_2 = 0$ separately, we can check if a linear mix of them equals zero:

$$\sum (Equation_i) = 0$$

But we can't just add the equations straight up. Cause if we did, the Simulator could make fake signatures that cancel each other out (like one is $+X$ off and the other is $-X$ off). So to stop this, the standard says to multiply each equation by a random 128-bit coefficient ($z_i$).

The batch equation then becomes:

$$\sum z_i ([S_i]B - [k_i]A_i - R_i) = 0$$

If we move things around to group by point type, we get:

$$\underbrace{-\left(\sum z_i S_i\right)}_{\text{Total scalar for } B} B + \sum [z_i] R_i + \sum [z_i k_i] A_i = 0$$

#### Algorithm

* Collecting Data: A loop to read the batch file. For each line, it decodes $R$, $A$ and $S$ and figures out $k$ (the hash). No math on curves yet, just parsing.

* Random Coefficients: For each signature, it gets a random 128-bit scalar $z_i$ with OsRng.

* Making the Vectors:
    It puts each $R_i$ into a points vector and its coefficient $z_i$ into a scalars vector. Then it puts each public key $A_i$ into the points vector and its coefficient $(z_i \cdot k_i)$ into the scalars vector. And keeps a running sum for the basepoint $B$: sum_s -= z_i * S_i.

* multiscalar multiplication: Puts the running sum sum_s and the basepoint $B$ into the vectors. Instead of writing my own Bos-Coster algorithm, I used the trait VartimeMultiscalarMul from the curve25519-dalek. I gave my big vectors of scalars and points to EdwardsPoint::vartime_multiscalar_mul(scalars, points).

If the final answer is the Identity point ($0$), then all signatures in the file are good. If not, at least one is fake.
