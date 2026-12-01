// Echo app: returns every value Express (body-parser + multer) parsed.
const express = require('express');
const multer = require('multer');

const app = express();
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(multer().any());

function flatten(v, out) {
  if (v === null || v === undefined) return;
  if (Array.isArray(v)) v.forEach((x) => flatten(x, out));
  else if (typeof v === 'object') for (const [k, x] of Object.entries(v)) { out.push(k); flatten(x, out); }
  else out.push(String(v));
}

app.all('*', (req, res) => {
  const seen = [];
  flatten(req.query, seen);
  flatten(req.body, seen);
  for (const f of req.files || []) seen.push(f.fieldname, f.originalname || '', f.buffer.toString('utf8'));
  res.json({ seen });
});

app.use((err, req, res, next) => res.status(400).json({ seen: [], error: String(err.message || err) }));
app.listen(Number(process.argv[2]), '127.0.0.1');
