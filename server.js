const express = require('express');
const mysql = require('mysql2');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());
app.use(cors());

const SECRET = "MY_SECRET_KEY";

const db = mysql.createConnection({
  host: 'localhost',
  user: 'root',
  password: '',
  database: 'portfolio'
});

/* ===== CREATE ADMIN (1 удаа ажиллуул) ===== */
app.get('/create-admin', async (req, res) => {
  const hash = await bcrypt.hash('admin123', 10);

  db.query(
    'INSERT INTO admin (username, password) VALUES (?,?)',
    ['admin', hash],
    () => res.send('admin created')
  );
});

/* ===== LOGIN (JWT) ===== */
app.post('/login', (req, res) => {
  const { username, password } = req.body;

  db.query('SELECT * FROM admin WHERE username=?', [username],
    async (err, result) => {

      if (result.length === 0)
        return res.json({ success:false });

      const user = result[0];

      const match = await bcrypt.compare(password, user.password);

      if (!match)
        return res.json({ success:false });

      const token = jwt.sign({ id:user.id }, SECRET, { expiresIn:'1h' });

      res.json({ success:true, token });
    }
  );
});

/* ===== AUTH MIDDLEWARE ===== */
function auth(req,res,next){
  const token = req.headers.authorization;
  if(!token) return res.sendStatus(403);

  jwt.verify(token, SECRET, (err,user)=>{
    if(err) return res.sendStatus(403);
    req.user = user;
    next();
  });
}

/* ===== PROJECT CRUD ===== */
app.get('/projects', (req,res)=>{
  db.query('SELECT * FROM projects',(e,r)=>res.json(r));
});

app.post('/projects', auth, (req,res)=>{
  const {name,description,tags,link} = req.body;
  db.query(
    'INSERT INTO projects (name,description,tags,link) VALUES (?,?,?,?)',
    [name,description,tags,link],
    ()=>res.json({success:true})
  );
});

app.put('/projects/:id', auth, (req,res)=>{
  const {name,description,tags,link} = req.body;
  db.query(
    'UPDATE projects SET name=?,description=?,tags=?,link=? WHERE id=?',
    [name,description,tags,link,req.params.id],
    ()=>res.json({success:true})
  );
});

app.delete('/projects/:id', auth,(req,res)=>{
  db.query('DELETE FROM projects WHERE id=?',[req.params.id],
    ()=>res.json({success:true})
  );
});

/* ===== MESSAGE ===== */
app.post('/messages',(req,res)=>{
  const {name,email,message} = req.body;

  db.query(
    'INSERT INTO messages (name,email,message) VALUES (?,?,?)',
    [name,email,message],
    ()=>res.json({success:true})
  );
});

app.get('/messages', auth,(req,res)=>{
  db.query('SELECT * FROM messages ORDER BY id DESC',
    (e,r)=>res.json(r)
  );
});

app.listen(3000,()=>console.log("🚀 running"));