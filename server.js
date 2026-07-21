// Feature Branch: Input Validation Defect Fixes
const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const path = require('path');

const app = express();
const PORT = 3000;

app.use(express.json());
// Serves static files from the public folder automatically
app.use(express.static(path.join(__dirname, 'public')));

// Initialize SQLite Database (In-Memory)
const db = new sqlite3.Database(':memory:', (err) => {
    if (err) console.error("DB Connection Error:", err.message);
    else console.log("Connected to in-memory SQLite database.");
});

// Setup Database Schema & Mock Data
db.serialize(() => {
    db.run(`CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL
    )`);

    // Seed a mock user: student@algoma.ca / Password: Password123!
    const salt = bcrypt.genSaltSync(10);
    const hash = bcrypt.hashSync("Password123!", salt);
    
    const stmt = db.prepare("INSERT INTO users (email, password_hash) VALUES (?, ?)");
    stmt.run("student@algoma.ca", hash);
    stmt.finalize();
    console.log("Mock user seeded: student@algoma.ca");
});

// Login API Route
app.post('/api/login', (req, res) => {
    const { email, password } = req.body;
// --- TASK C: INPUT VALIDATION & DEFECT FIX ---
    // 1. Check for missing required fields
    if (!email || !password) {
        return res.status(400).json({ message: "Email and password are required." });
    }

    // 2. Validate maximum length boundaries (Fixes TC-07)
    if (email.length > 255 || password.length > 100) {
        return res.status(400).json({ message: "Input length exceeds maximum allowed limit." });
    }

    // 3. Email format structure check (Fixes TC-04)
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
        return res.status(400).json({ message: "Invalid email format." });
    }
    // ----------------------------------------------
    // Query user by email
    db.get("SELECT * FROM users WHERE email = ?", [email], (err, user) => {
        if (err) {
            return res.status(500).json({ message: "An internal server error occurred." });
        }
        
        if (!user) {
            // Generic error message to prevent user enumeration security flaws
            return res.status(401).json({ message: "Invalid email or password." });
        }

        // Verify hashed password safely
        const passwordMatch = bcrypt.compareSync(password, user.password_hash);
        if (passwordMatch) {
            return res.status(200).json({ message: "Login successful!" });
        } else {
            return res.status(401).json({ message: "Invalid email or password." });
        }
    });
});

app.listen(PORT, () => {
    console.log(`Server running smoothly on http://localhost:${PORT}`);
});