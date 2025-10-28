
import express from "express";
import cors from "cors";
import bcrypt from "bcryptjs";
import cookieParser from "cookie-parser";
import { Low } from "lowdb";
import { JSONFile } from "lowdb/node";
import { nanoid } from "nanoid";
import QRCode from "qrcode";
import path from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const adapter = new JSONFile("db.json");
const db = new Low(adapter, { users: [], admins: [], events: [], logs: [] });
await db.read();
await db.write();

// default admin if none
if (db.data.admins.length === 0) {
  const hash = bcrypt.hashSync("SportsKings00!", 10);
  db.data.admins.push({
    id: nanoid(),
    email: "admin@example.com",
    passwordHash: hash,
    role: "admin"
  });
  await db.write();
}

const app = express();
app.use(cors());
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));

// auth helpers
function requireParent(req,res,next){
  const id = req.cookies.parentId;
  const u = db.data.users.find(x=>x.id===id);
  if(!u) return res.status(401).json({error:"parent_not_logged_in"});
  req.user = u;
  next();
}
function requireAdmin(req,res,next){
  const id = req.cookies.adminId;
  const a = db.data.admins.find(x=>x.id===id);
  if(!a) return res.status(401).json({error:"admin_not_logged_in"});
  req.admin = a;
  next();
}

// ===== PARENT AUTH =====
app.post("/api/parent/signup", async (req,res)=>{
  const {parentName,email,password,players} = req.body;
  if(!email||!password||!parentName) return res.status(400).json({error:"missing"});
  if(db.data.users.find(u=>u.email===email)) return res.status(400).json({error:"exists"});
  const hash = bcrypt.hashSync(password,10);
  const newU = {
    id:nanoid(),
    parentName,
    email,
    passwordHash:hash,
    players: players || []
  };
  db.data.users.push(newU);
  await db.write();
  res.cookie("parentId",newU.id,{httpOnly:true});
  res.json({ok:true});
});

app.post("/api/parent/login",(req,res)=>{
  const {email,password} = req.body;
  const u = db.data.users.find(x=>x.email===email);
  if(!u) return res.status(400).json({error:"bad"});
  if(!bcrypt.compareSync(password,u.passwordHash)) return res.status(400).json({error:"bad"});
  res.cookie("parentId",u.id,{httpOnly:true});
  res.json({ok:true});
});

app.get("/api/parent/me",requireParent,(req,res)=>{
  res.json(req.user);
});

// ===== ADMIN AUTH =====
app.post("/api/admin/login",(req,res)=>{
  const {email,password} = req.body;
  const a = db.data.admins.find(x=>x.email===email);
  if(!a) return res.status(400).json({error:"bad"});
  if(!bcrypt.compareSync(password,a.passwordHash)) return res.status(400).json({error:"bad"});
  res.cookie("adminId",a.id,{httpOnly:true});
  res.json({ok:true});
});

app.post("/api/admin/logout",requireAdmin,(req,res)=>{
  res.clearCookie("adminId");
  res.json({ok:true});
});

// ===== EVENTS (ADMIN) =====
app.post("/api/admin/events",requireAdmin, async (req,res)=>{
  const {eventName} = req.body;
  const ev = {
    id:nanoid(),
    eventName,
    createdAt:Date.now(),
    archived:false,
    createdBy:req.admin.id
  };
  db.data.events.push(ev);
  await db.write();
  res.json(ev);
});

app.get("/api/admin/events-split",requireAdmin,(req,res)=>{
  res.json({
    active: db.data.events.filter(e=>!e.archived),
    archived: db.data.events.filter(e=>e.archived)
  });
});

app.post("/api/admin/events/:eventId/archive",requireAdmin, async (req,res)=>{
  const ev = db.data.events.find(e=>e.id===req.params.eventId);
  if(!ev) return res.status(404).json({error:"not_found"});
  ev.archived = !!req.body.archived;
  await db.write();
  res.json({ok:true, event:ev});
});

app.get("/api/admin/events/:id",requireAdmin, async (req,res)=>{
  const ev = db.data.events.find(e=>e.id===req.params.id);
  if(!ev) return res.status(404).json({error:"not_found"});
  const checkinURL = `/checkin.html?eventId=${ev.id}`;
  const qrDataURL = await QRCode.toDataURL(checkinURL);
  const logs = db.data.logs
    .filter(l=>l.eventId===ev.id)
    .sort((a,b)=>b.timestamp-a.timestamp)
    .map(l=>({
      ...l,
      parentName: db.data.users.find(u=>u.id===l.parentUserId)?.parentName || "?"
    }));
  res.json({
    event:ev,
    qrDataURL,
    checkinURL,
    logs
  });
});

// CSV export for Excel
app.get("/api/admin/events/:id/export",requireAdmin,(req,res)=>{
  const ev = db.data.events.find(e=>e.id===req.params.id);
  if(!ev) return res.status(404).send("missing");
  const rows = db.data.logs
    .filter(l=>l.eventId===ev.id)
    .sort((a,b)=>a.timestamp-b.timestamp)
    .map(l=>{
      const parentName = db.data.users.find(u=>u.id===l.parentUserId)?.parentName || "?";
      return {
        time:new Date(l.timestamp).toISOString(),
        playerName:l.playerName,
        parentName,
        action:l.action
      };
    });

  const header = "time,playerName,parentName,action\n";
  const body = rows.map(r=>`${r.time},${r.playerName},${r.parentName},${r.action}`).join("\n");
  const csv = header + body + "\n";

  res.setHeader("Content-Type","text/csv");
  res.setHeader("Content-Disposition",`attachment; filename="${ev.eventName.replace(/[^a-z0-9]/gi,'_')}_logs.csv"`);
  res.send(csv);
});

// ===== CHECK-IN / CHECK-OUT (PARENT) =====
app.get("/api/event/:id",requireParent,(req,res)=>{
  const ev = db.data.events.find(e=>e.id===req.params.id);
  if(!ev) return res.status(404).json({error:"noevent"});
  res.json({eventName:ev.eventName, eventId:ev.id, archived:ev.archived});
});

app.post("/api/check",requireParent, async (req,res)=>{
  const {eventId,playerName,action} = req.body;
  const ev = db.data.events.find(e=>e.id===eventId);
  if(!ev) return res.status(400).json({error:"noevent"});

  const allowed = req.user.players.find(p=>p.playerName===playerName);
  if(!allowed) return res.status(403).json({error:"notyourplayer"});

  const log = {
    id:nanoid(),
    eventId,
    parentUserId:req.user.id,
    playerName,
    action,
    timestamp:Date.now()
  };
  db.data.logs.push(log);
  await db.write();

  res.json({ok:true, log});
});

// default route -> parent login
app.get("/", (req,res)=>{
  res.sendFile(path.join(__dirname,"public","index.html"));
});

app.listen(process.env.PORT||3000,()=>{
  console.log("Server running");
});
