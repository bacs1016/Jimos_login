const express = require('express');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const session = require('express-session');
const path = require('path');

const app = express();
const db = new Database('users.db');
db.prepare(`CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE,
  password TEXT,
  nickname TEXT,
  email TEXT
)`).run();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(session({ secret: 'jimos-secret-change-me', resave: false, saveUninitialized: false }));
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/home', (req, res) => {
  if (!req.session.user) return res.redirect('/');
  res.send('<h2>登录成功，欢迎 ' + req.session.user + '</h2><a href="/logout">退出</a>');
});
app.get('/logout', (req, res) => req.session.destroy(() => res.redirect('/')));

app.post('/api/register', (req, res) => {
  const { username, password, nickname, email } = req.body;
  if (!username || !password) return res.json({ ok: false, msg: '用户名密码必填' });
  const hash = bcrypt.hashSync(password, 10);
  try {
    db.prepare('INSERT INTO users(username,password,nickname,email) VALUES(?,?,?,?)').run(username, hash, nickname, email);
    req.session.user = username;
    res.json({ ok: true, msg: '注册成功' });
  } catch (e) {
    res.json({ ok: false, msg: '用户名已存在' });
  }
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const u = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  if (!u || !bcrypt.compareSync(password, u.password)) return res.json({ ok: false, msg: '账号或密码错误' });
  req.session.user = username;
  res.json({ ok: true, msg: '登录成功' });
});

app.listen(3000, () => console.log('running on 3000'));
