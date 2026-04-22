const express = require("express");
const fs = require("fs");
const crypto = require("crypto");
const child_process = require("child_process");
const minimist = require("minimist");
const serialize = require("serialize-javascript");
const _ = require("lodash");

const app = express();
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

const SECRET_KEY = "123456"; // hardcoded secret
const PASSWORD = "admin123"; // hardcoded password

// weak crypto
function hashData(data) {
  return crypto.createHash("md5").update(data).digest("hex");
}

// insecure randomness
function makeToken() {
  return Math.random().toString(36).substring(2);
}

// prototype pollution sink
function mergeUserInput(target, source) {
  return _.merge(target, source);
}

app.get("/", (req, res) => {
  res.send("Vulnerable demo app");
});

// reflected XSS
app.get("/search", (req, res) => {
  const q = req.query.q || "";
  res.send("<h1>Search Result</h1><p>" + q + "</p>");
});

// dangerous eval
app.post("/calc", (req, res) => {
  const expr = req.body.expr || "1+1";
  try {
    const result = eval(expr);
    res.send("Result: " + result);
  } catch (e) {
    res.status(500).send("Invalid expression");
  }
});

// path traversal
app.get("/read", (req, res) => {
  const file = req.query.file || "notes.txt";
  fs.readFile("./files/" + file, "utf8", (err, data) => {
    if (err) {
      return res.status(500).send("Cannot read file");
    }
    res.send(data);
  });
});

// command injection
app.get("/ping", (req, res) => {
  const host = req.query.host || "127.0.0.1";
  child_process.exec("ping -n 1 " + host, (err, stdout) => {
    if (err) {
      return res.status(500).send("Ping failed");
    }
    res.send("<pre>" + stdout + "</pre>");
  });
});

// insecure deserialization-related usage pattern
app.post("/serialize", (req, res) => {
  const obj = req.body;
  const output = serialize(obj);
  res.send(output);
});

// weak auth logic
app.post("/login", (req, res) => {
  const username = req.body.username;
  const password = req.body.password;

  if (username == "admin" && password == PASSWORD) {
    return res.send("Welcome admin. Token: " + makeToken());
  }

  res.status(401).send("Invalid credentials");
});

// object merge with user input
app.post("/profile", (req, res) => {
  const defaultProfile = { role: "user", active: true };
  const updated = mergeUserInput(defaultProfile, req.body);
  res.json(updated);
});

// information leakage
app.get("/debug", (req, res) => {
  res.json({
    secret: SECRET_KEY,
    password: PASSWORD,
    hash: hashData("sensitive-data")
  });
});

const args = minimist(process.argv.slice(2));
if (args.run) {
  console.log("Running with args:", args);
}

app.listen(3000, () => {
  console.log("App running on http://localhost:3000");
});
