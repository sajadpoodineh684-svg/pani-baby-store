require("dotenv").config();
const express=require("express"), helmet=require("helmet"), rateLimit=require("express-rate-limit");
const bcrypt=require("bcryptjs"), jwt=require("jsonwebtoken"), Database=require("better-sqlite3");
const path=require("path");
const app=express();
const PORT=process.env.PORT||3000;
if(!process.env.JWT_SECRET || process.env.JWT_SECRET.length<32) {
 console.warn("WARNING: Set a long random JWT_SECRET in .env before production.");
}
app.use(helmet({contentSecurityPolicy:{directives:{
 defaultSrc:["'self'"],scriptSrc:["'self'"],styleSrc:["'self'","'unsafe-inline'"],
 imgSrc:["'self'","data:"],connectSrc:["'self'"],objectSrc:["'none'"],upgradeInsecureRequests:null
}}}));
app.use(express.json({limit:"20kb"}));
app.use(express.urlencoded({extended:false,limit:"20kb"}));
app.use("/api",rateLimit({windowMs:15*60*1000,max:180,standardHeaders:true,legacyHeaders:false}));
const db=new Database("store.db");
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,category TEXT NOT NULL,description TEXT NOT NULL DEFAULT '',price INTEGER NOT NULL,stock INTEGER NOT NULL DEFAULT 0,image TEXT NOT NULL DEFAULT '',active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY AUTOINCREMENT,customer TEXT NOT NULL,phone TEXT NOT NULL,address TEXT NOT NULL,items TEXT NOT NULL,total INTEGER NOT NULL,status TEXT NOT NULL DEFAULT 'در انتظار تماس',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
`);
if(db.prepare("SELECT count(*) n FROM products").get().n===0){
 const seed=[
 ["ست دورس و شلوار","ست کودک","ست راحتی کودک",399000,10,""],
 ["جلیقه + هودی + شلوار","ست کودک","ست سه تکه",899000,8,""],
 ["لباس کودک جدید","لباس کودک","مدل جدید پانی بی بی",349000,12,""]
 ];
 const ins=db.prepare("INSERT INTO products(name,category,description,price,stock,image) VALUES(?,?,?,?,?,?)");
 seed.forEach(p=>ins.run(...p));
}
const tokenFor=u=>jwt.sign({user:u},process.env.JWT_SECRET,{expiresIn:"2h"});
function auth(req,res,next){
 const h=req.headers.authorization||"", token=h.startsWith("Bearer ")?h.slice(7):"";
 try{const d=jwt.verify(token,process.env.JWT_SECRET);if(d.user!==process.env.ADMIN_USERNAME)throw 0;next();}
 catch(e){res.status(401).json({error:"ورود مدیر لازم است"});}
}
app.get("/api/products",(req,res)=>res.json(db.prepare("SELECT id,name,category,description,price,stock,image FROM products WHERE active=1 ORDER BY id DESC").all()));
app.post("/api/admin/login",rateLimit({windowMs:15*60*1000,max:8}),async(req,res)=>{
 const {username,password}=req.body||{};
 if(!username||!password||username!==process.env.ADMIN_USERNAME||!process.env.ADMIN_PASSWORD){return res.status(401).json({error:"نام کاربری یا رمز اشتباه است"});}
 // Use bcrypt hash in environment in production; bootstrap compares configured secret safely via timing-resistant hash.
 const hash=await bcrypt.hash(process.env.ADMIN_PASSWORD,12);
 const ok=await bcrypt.compare(password,hash);
 if(!ok)return res.status(401).json({error:"نام کاربری یا رمز اشتباه است"});
 res.json({token:tokenFor(username)});
});
app.get("/api/admin/orders",auth,(req,res)=>res.json(db.prepare("SELECT * FROM orders ORDER BY id DESC").all()));
app.post("/api/admin/products",auth,(req,res)=>{
 const {name,category,description="",price,stock=0,image=""}=req.body||{};
 if(typeof name!=="string"||name.trim().length<2||name.length>100||typeof category!=="string"||category.length>60||!Number.isInteger(Number(price))||Number(price)<0||!Number.isInteger(Number(stock))||Number(stock)<0||Number(stock)>100000)return res.status(400).json({error:"اطلاعات محصول معتبر نیست"});
 const result=db.prepare("INSERT INTO products(name,category,description,price,stock,image) VALUES(?,?,?,?,?,?)").run(name.trim(),category.trim(),String(description).slice(0,500),Number(price),Number(stock),String(image).slice(0,500));
 res.json({id:result.lastInsertRowid});
});
app.patch("/api/admin/products/:id",auth,(req,res)=>{
 const {name,category,description="",price,stock=0,image="",active=1}=req.body||{};
 if(typeof name!=="string"||name.trim().length<2||!Number.isInteger(Number(price))||Number(price)<0||!Number.isInteger(Number(stock))||Number(stock)<0)return res.status(400).json({error:"اطلاعات معتبر نیست"});
 const r=db.prepare("UPDATE products SET name=?,category=?,description=?,price=?,stock=?,image=?,active=? WHERE id=?").run(name.trim(),String(category||"").slice(0,60),String(description).slice(0,500),Number(price),Number(stock),String(image).slice(0,500),active?1:0,Number(req.params.id));
 res.json({updated:r.changes});
});
app.post("/api/orders",rateLimit({windowMs:10*60*1000,max:12}),(req,res)=>{
 const {customer,phone,address,items}=req.body||{};
 if(typeof customer!=="string"||customer.trim().length<2||customer.length>100||typeof phone!=="string"||phone.length<8||phone.length>20||typeof address!=="string"||address.trim().length<8||address.length>500||!Array.isArray(items)||items.length<1||items.length>30)return res.status(400).json({error:"اطلاعات سفارش کامل یا معتبر نیست"});
 let total=0,validated=[];
 const get=db.prepare("SELECT id,name,price,stock FROM products WHERE id=? AND active=1");
 for(const it of items){const p=get.get(Number(it.id)),qty=Number(it.qty);if(!p||!Number.isInteger(qty)||qty<1||qty>20||p.stock<qty)return res.status(400).json({error:"محصول یا تعداد درخواستی موجود نیست"});total+=p.price*qty;validated.push({id:p.id,name:p.name,price:p.price,qty});}
 const tx=db.transaction(()=>{for(const it of validated)db.prepare("UPDATE products SET stock=stock-? WHERE id=?").run(it.qty,it.id);return db.prepare("INSERT INTO orders(customer,phone,address,items,total) VALUES(?,?,?,?,?)").run(customer.trim(),phone.trim(),address.trim(),JSON.stringify(validated),total).lastInsertRowid;});
 const id=tx();res.status(201).json({orderId:id,total,message:"سفارش ثبت شد. برای نهایی‌سازی پرداخت باید درگاه رسمی متصل شود."});
});
app.use(express.static(path.join(__dirname,"public")));
app.listen(PORT,()=>console.log(`Pani Baby running on http://localhost:${PORT}`));
