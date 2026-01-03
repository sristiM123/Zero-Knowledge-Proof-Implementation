// ===== Public parameters (must match server) =====
const P = BigInt("208351617316091241234326746312124448251235562226470491514186331217050270460481");
const G = 2n;
const Q = P - 1n;

// ===== Helper: modular exponentiation (base^exp mod mod) =====
function modPow(base, exp, mod) {
    base %= mod;
    let result = 1n;
    while (exp > 0n) {
        if (exp & 1n) result = (result * base) % mod;
        base = (base * base) % mod;
        exp >>= 1n;
    }
    return result;
}

// ===== Helper: cryptographically strong random BigInt in [1, Q-1] =====
function randomBigInt() {
    if (window.crypto && window.crypto.getRandomValues) {
        const array = new Uint32Array(8); // 8 * 32 = 256 bits
        window.crypto.getRandomValues(array);
        let r = 0n;
        for (let i = 0; i < array.length; i++) {
            r = (r << 32n) + BigInt(array[i]);
        }
        return (r % (Q - 1n)) + 1n;
    } else {
        // Fallback (not ideal, but OK as last resort for demo)
        let r = BigInt(Math.floor(Math.random() * Number.MAX_SAFE_INTEGER));
        return (r % (Q - 1n)) + 1n;
    }
}

// ===== LOGGING =====
const logDiv = document.getElementById("log");
function log(msg) {
    logDiv.textContent += msg + "\n";
}

// ===== NEW: Derive secret x from password using PBKDF2 =====
// This replaces the old simple mapping and makes the project more rigorous.
async function deriveSecretFromPassword(password) {
    // If Web Crypto PBKDF2 is available, use it
    if (window.crypto && window.crypto.subtle) {
        const enc = new TextEncoder();

        // Convert password to key material
        const keyMaterial = await window.crypto.subtle.importKey(
            "raw",
            enc.encode(password),
            { name: "PBKDF2" },
            false,
            ["deriveBits"]
        );

        // Fixed salt for demo. In a real system, you would use per-user random salt.
        const salt = enc.encode("zkp-demo-salt");

        // Derive 256 bits from the password
        const bits = await window.crypto.subtle.deriveBits(
            {
                name: "PBKDF2",
                salt: salt,
                iterations: 100000,
                hash: "SHA-256"
            },
            keyMaterial,
            256 // number of bits
        );

        const byteArray = new Uint8Array(bits);
        let x = 0n;
        for (let i = 0; i < byteArray.length; i++) {
            x = (x << 8n) + BigInt(byteArray[i]);
        }

        x = x % Q;
        if (x === 0n) x = 1n; // avoid 0 as secret
        return x;
    } else {
        // Fallback: keep the old simple method if PBKDF2 is not supported
        log("Warning: crypto.subtle not available, using simple password mapping.");
        let x = 0n;
        for (let i = 0; i < password.length; i++) {
            x = (x * 128n + BigInt(password.charCodeAt(i))) % Q;
        }
        if (x === 0n) x = 1n;
        return x;
    }
}

// ===== REGISTRATION =====
document.getElementById("registerForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const username = document.getElementById("regUsername").value.trim();
    const password = document.getElementById("regPassword").value;

    if (!username || !password) {
        log("Registration: missing username or password");
        return;
    }

    try {
        const x = await deriveSecretFromPassword(password); // async now
        const y = modPow(G, x, P);

        log(`Register: derived secret x (via PBKDF2) and public key y for user ${username}`);

        const res = await fetch("/api/register", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                username,
                y: y.toString()
            })
        });

        const data = await res.json();
        log("Register response: " + JSON.stringify(data));
    } catch (err) {
        console.error(err);
        log("Registration error: " + err.message);
    }
});

// ===== LOGIN (ZKP) =====
document.getElementById("loginForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const username = document.getElementById("loginUsername").value.trim();
    const password = document.getElementById("loginPassword").value;

    if (!username || !password) {
        log("Login: missing username or password");
        return;
    }

    try {
        const x = await deriveSecretFromPassword(password); // async now
        const r = randomBigInt();
        const t = modPow(G, r, P);

        log(`Login: commitment t computed for user ${username}`);

        // Step 1: send t to server, get challenge c
        let res = await fetch("/api/auth/challenge", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                username,
                t: t.toString()
            })
        });

        let data = await res.json();
        if (!data.ok) {
            log("Challenge error: " + JSON.stringify(data));
            return;
        }

        const c = BigInt(data.c);
        log(`Received challenge c = ${c}`);

        // Step 2: compute s = r + c * x mod (p-1)
        const s = (r + c * x) % Q;

        // Step 3: send s for verification
        res = await fetch("/api/auth/verify", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                username,
                s: s.toString()
            })
        });

        data = await res.json();
        log("Verify response: " + JSON.stringify(data));
    } catch (err) {
        console.error(err);
        log("Login error: " + err.message);
    }
});
