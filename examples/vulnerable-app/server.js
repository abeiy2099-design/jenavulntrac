// Intentionally vulnerable sample. Do not deploy.
const express = require("express");
const { exec } = require("child_process");
const jwt = require("jsonwebtoken");
const _ = require("lodash");

const app = express();
const JWT_SECRET = "shop-dev-secret"; // hardcoded signing key

app.get("/calc", (req, res) => {
  // code injection: user input reaches eval
  res.send(String(eval(req.query.expr)));
});

app.get("/ping", (req, res) => {
  // command injection: user input in a shell command
  exec("ping -c 1 " + req.query.host, (err, out) => res.send(out));
});

app.get("/token", (req, res) => {
  const token = jwt.sign({ user: req.query.user }, JWT_SECRET);
  res.send(token);
});

app.post("/settings", express.json(), (req, res) => {
  // prototype pollution via deep merge of user input
  const settings = _.merge({}, req.body);
  res.json(settings);
});

app.get("/hello", (req, res) => {
  // reflected XSS
  res.send("<h1>Hello " + req.query.name + "</h1>");
});

app.listen(3000);
