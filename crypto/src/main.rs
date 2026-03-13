use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{Identity, VartimeMultiscalarMul, BasepointTable};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha512};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use subtle::{Choice, ConditionallySelectable}; 

fn constant_time_montgomery_ladder(scalar: &Scalar, point: &EdwardsPoint) -> EdwardsPoint {
    let mut r0 = EdwardsPoint::identity();
    let mut r1 = *point;
    let bytes = scalar.to_bytes();

    let mut previous_bit = 0u8;

    for i in (0..256).rev() {
        let byte_idx = i / 8;
        let bit_idx = i % 8;
        let bit = (bytes[byte_idx] >> bit_idx) & 1;

        let swap = previous_bit ^ bit;
        let choice = Choice::from(swap);

        //conditional swap in constant time (no branching\ifs)
        let mut temp0 = r0;
        temp0.conditional_assign(&r1, choice);
        let mut temp1 = r1;
        temp1.conditional_assign(&r0, choice);
        r0 = temp0;
        r1 = temp1;

        r1 = r0 + r1;
        r0 = r0 + r0;
        previous_bit = bit;
    }

    //undo last swap if needed
    let choice = Choice::from(previous_bit);
    let mut temp0 = r0;
    temp0.conditional_assign(&r1, choice);
    r0 = temp0;

    r0
}


fn multiexponentiation_straus(
    a: &Scalar,
    p: &EdwardsPoint,
    b: &Scalar,
    q: &EdwardsPoint,
) -> EdwardsPoint {
    //[0, Q, P, P+Q]
    let t00 = EdwardsPoint::identity();
    let t10 = *p; 
    let t01 = *q;
    let t11 = p + q;
    let lookup = [t00, t01, t10, t11]; 
    let mut r_point = EdwardsPoint::identity();
    let a_bytes = a.to_bytes();
    let b_bytes = b.to_bytes();

    for i in (0..256).rev() {
        r_point = r_point + r_point; //doubling
        let byte_idx = i / 8;
        let bit_idx = i % 8;
        let bit_a = (a_bytes[byte_idx] >> bit_idx) & 1;
        let bit_b = (b_bytes[byte_idx] >> bit_idx) & 1;
        let index = ((bit_a << 1) | bit_b) as usize;
        r_point = r_point + lookup[index];
    }
    r_point
}

fn sha512(input: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(input);
    let result = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&result);
    out
}

fn clamp_scalar(scalar_bytes: &mut [u8; 32]) {
    scalar_bytes[0] &= 248;
    scalar_bytes[31] &= 127;
    scalar_bytes[31] |= 64;
}

fn scalar_from_sha512(hasher: Sha512) -> Scalar {
    let result = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(&result);
    Scalar::from_bytes_mod_order_wide(&out) 
}

fn cmd_keygen(prefix: &str, constant_time: bool) {
    let mut sk_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut sk_bytes);
    let h = sha512(&sk_bytes);
    
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&h[0..32]);
    clamp_scalar(&mut s_bytes);
    
    let s = Scalar::from_bytes_mod_order(s_bytes);
    
    //constant time decision to use montgomery ladder or standard multiplication
    let a_point = if constant_time {
        let basepoint = ED25519_BASEPOINT_TABLE.basepoint();
        constant_time_montgomery_ladder(&s, &basepoint)
    } else {
        EdwardsPoint::mul_base(&s)
    };

    let pk_bytes = a_point.compress().to_bytes();

    let sk_filename = format!("{}.sk", prefix);
    let pk_filename = format!("{}.pk", prefix);

    fs::write(&sk_filename, sk_bytes).expect("Failed to write sk file");
    fs::write(&pk_filename, pk_bytes).expect("Failed to write pk file");

    let ct_status = if constant_time { "(Constant-Time)" } else { "(Standard)" };
    println!("Keys generated {}: {} and {}", ct_status, sk_filename, pk_filename);
}

fn cmd_sign(prefix: &str, datafile: &str, sigfile: &str, constant_time: bool) {
    let sk_filename = format!("{}.sk", prefix);
    let sk_bytes = fs::read(&sk_filename).expect("Failed to read sk file");
    let pk_filename = format!("{}.pk", prefix);
    //retrieve PK (A)
    let pk_bytes = match fs::read(&pk_filename) {
        Ok(bytes) => bytes,
        Err(_) => {
            let h = sha512(&sk_bytes);
            let mut s_b = [0u8; 32];
            s_b.copy_from_slice(&h[0..32]);
            clamp_scalar(&mut s_b);
            let s = Scalar::from_bytes_mod_order(s_b);
            
            if constant_time {
                let basepoint = ED25519_BASEPOINT_TABLE.basepoint();
                constant_time_montgomery_ladder(&s, &basepoint).compress().to_bytes().to_vec()
            } else {
                EdwardsPoint::mul_base(&s).compress().to_bytes().to_vec()
            }
        }
    };
    let msg = fs::read(datafile).expect("Failed to read data file");

    let h_sk = sha512(&sk_bytes);
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&h_sk[0..32]);
    clamp_scalar(&mut s_bytes);
    let s = Scalar::from_bytes_mod_order(s_bytes);
    let prefix_bytes = &h_sk[32..64];

    //r = H(prefix || M)
    let mut hasher_r = Sha512::new();
    hasher_r.update(prefix_bytes);
    hasher_r.update(&msg);
    let r_scalar = scalar_from_sha512(hasher_r);

    //R = [r]B | constant time decision
    let r_point = if constant_time {  
        let basepoint = ED25519_BASEPOINT_TABLE.basepoint();
        constant_time_montgomery_ladder(&r_scalar, &basepoint)
    } else {
        EdwardsPoint::mul_base(&r_scalar)
    };
    let r_bytes = r_point.compress().to_bytes();

    //k = H(R || A || M)
    let mut hasher_k = Sha512::new();
    hasher_k.update(&r_bytes);
    hasher_k.update(&pk_bytes);
    hasher_k.update(&msg);
    let k_scalar = scalar_from_sha512(hasher_k);

    //S = r + k * s
    let s_final = r_scalar + k_scalar * s;
    let s_final_bytes = s_final.to_bytes();

    //signature = R || S
    let mut signature = Vec::new();
    signature.extend_from_slice(&r_bytes);
    signature.extend_from_slice(&s_final_bytes);

    fs::write(sigfile, signature).expect("Failed to write sig file");
    let ct_status = if constant_time { "(Constant-Time)" } else { "(Standard)" };
    println!("Signature generated {}.", ct_status);
}

fn cmd_verify(pkfile: &str, datafile: &str, sigfile: &str) {
    let pk_bytes = fs::read(pkfile).expect("Failed to read pk file");
    let sig_bytes = fs::read(sigfile).expect("Failed to read sig file");
    let msg = fs::read(datafile).expect("Failed to read data file");

    if sig_bytes.len() != 64 || pk_bytes.len() != 32 { 
        println!("REJECT"); return; 
    }

    //parsing A
    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(&pk_bytes);
    let a_point = match CompressedEdwardsY(pk_arr).decompress() {
        Some(p) => p,
        None => { println!("REJECT"); return; }
    };

    //parsing signature (R, S)
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig_bytes[0..32]);
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig_bytes[32..64]);

    let s_scalar = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes));
    if s_scalar.is_none() { println!("REJECT"); return; }
    let s_scalar = s_scalar.unwrap();

    let r_point = match CompressedEdwardsY(r_bytes).decompress() {
        Some(p) => p,
        None => { println!("REJECT"); return; }
    };

    //checking [S]B - [k]A == R
    let mut hasher_k = Sha512::new();
    hasher_k.update(&r_bytes);
    hasher_k.update(&pk_bytes);
    hasher_k.update(&msg);
    let k_scalar = scalar_from_sha512(hasher_k);
    let basepoint = ED25519_BASEPOINT_TABLE.basepoint(); 
    let k_neg = -k_scalar; 

    //faster verification with multiexponentiation
    let result = multiexponentiation_straus(&s_scalar, &basepoint, &k_neg, &a_point);
    if result == r_point {
        println!("ACCEPT");
    } else {
        println!("REJECT");
    }
}

fn cmd_batch(batchfile: &str) {
    let file = fs::File::open(batchfile).expect("Failed to open batch file");
    let reader = BufReader::new(file);

    //multiscalar multiplication)
    let mut scalars: Vec<Scalar> = Vec::new();
    let mut points: Vec<EdwardsPoint> = Vec::new();
    
    //accumulator for basepoint B: sum_s = - sum(z_i * S_i)
    let mut sum_s = Scalar::ZERO;

    for line in reader.lines() {
        let line = line.expect("Failed to read line");
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 3 { continue; } 

        let pkfile = parts[0];
        let datafile = parts[1];
        let sigfile = parts[2];

        let pk_bytes = match fs::read(pkfile) { Ok(b) => b, Err(_) => { println!("REJECT"); return; } };
        let sig_bytes = match fs::read(sigfile) { Ok(b) => b, Err(_) => { println!("REJECT"); return; } };
        let msg = match fs::read(datafile) { Ok(b) => b, Err(_) => { println!("REJECT"); return; } };

        if pk_bytes.len() != 32 || sig_bytes.len() != 64 { println!("REJECT"); return; }

        let mut pk_arr = [0u8; 32]; pk_arr.copy_from_slice(&pk_bytes);
        let a_point = match CompressedEdwardsY(pk_arr).decompress() {
            Some(p) => p,
            None => { println!("REJECT"); return; }
        };

        let mut r_arr = [0u8; 32]; r_arr.copy_from_slice(&sig_bytes[0..32]);
        let mut s_arr = [0u8; 32]; s_arr.copy_from_slice(&sig_bytes[32..64]);

        let s_scalar = match Option::<Scalar>::from(Scalar::from_canonical_bytes(s_arr)) {
            Some(s) => s,
            None => { println!("REJECT"); return; }
        };

        let r_point = match CompressedEdwardsY(r_arr).decompress() {
            Some(p) => p,
            None => { println!("REJECT"); return; }
        };

        //k_i = H(R || A || M)
        let mut hasher = Sha512::new();
        hasher.update(&r_arr);
        hasher.update(&pk_arr);
        hasher.update(&msg);
        let k_scalar = scalar_from_sha512(hasher);

        //random 128 bits z_i
        let mut z_bytes = [0u8; 32]; 
        OsRng.fill_bytes(&mut z_bytes[0..16]); 
        let z_scalar = Scalar::from_bytes_mod_order(z_bytes);

        //(- sum(z * S)) * B + sum(z * R) + sum(z * k) * A = 0
        //B: -(z * s)
        sum_s = sum_s - (z_scalar * s_scalar);

        //R: z
        scalars.push(z_scalar);
        points.push(r_point);

        //A: z * k
        scalars.push(z_scalar * k_scalar);
        points.push(a_point);
    }
    scalars.push(sum_s);
    points.push(ED25519_BASEPOINT_TABLE.basepoint());

    // if the result is the identity then all signatures are valid
    let result = EdwardsPoint::vartime_multiscalar_mul(scalars, points);
    if result == EdwardsPoint::identity() {
        println!("ACCEPT");
    } else {
        println!("REJECT");
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        println!("Usage: keygen|keygen-ct|sign|sign-ct|verify|batch ...");
        return;
    }

    match args[1].as_str() {
        "keygen" => {
            if args.len() == 3 { cmd_keygen(&args[2], false); } 
            else { println!("Usage: keygen <prefix>"); }
        }
        "keygen-ct" => {
            if args.len() == 3 { cmd_keygen(&args[2], true); } 
            else { println!("Usage: keygen-ct <prefix>"); }
        }
        "sign" => {
            if args.len() == 5 { cmd_sign(&args[2], &args[3], &args[4], false); }
            else { println!("Usage: sign <prefix> <data> <sig>"); }
        }
        "sign-ct" => {
            if args.len() == 5 { cmd_sign(&args[2], &args[3], &args[4], true); }
            else { println!("Usage: sign-ct <prefix> <data> <sig>"); }
        }
        "verify" => {
            if args.len() == 5 { cmd_verify(&args[2], &args[3], &args[4]); }
            else { println!("Usage: verify <pk> <data> <sig>"); }
        }
        "batch" => {
            if args.len() == 3 { cmd_batch(&args[2]); }
            else { println!("Usage: batch <batchfile>"); }
        }
        _ => println!("Unknown command"),
    }
}