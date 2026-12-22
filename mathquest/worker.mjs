import html from './index.html'
const check=(v,msg)=>{if(!v)throw new Error(msg,{cause:'user'})}
const hex=n=>Array.from(crypto.getRandomValues(new Uint8Array(n)),x=>x.toString(16).padStart(2,'0')).join('')
const rand=n=>crypto.getRandomValues(new Uint32Array(1))[0]%n
const headers={'Cache-Control':'no-store','X-Frame-Options':'DENY','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'}
export default {async fetch(req,env){
 let url=new URL(req.url)
 if(req.method==='GET'&&url.pathname==='/health'){
  try{
   const db=env.SCHOOL.get(env.SCHOOL.idFromName('mathquest-62'))
   const probe=await db.fetch(new Request(url.origin+'/api',{method:'POST',body:'{"op":"me"}'}))
   if(probe.ok&&(await probe.json()).result===null)return Response.json({game:'MathQuest',version:'7.1.1',online:true},{headers})
  }catch{}
  return Response.json({game:'MathQuest',version:'7.1.1',online:false},{headers,status:503})
 }
 if(['GET','HEAD'].includes(req.method)&&['/','/mathquest/','/mathquest/index.html'].includes(url.pathname))return new Response(html,{headers:{...headers,'Content-Type':'text/html; charset=utf-8'}})
 if(url.pathname!=='/api'||req.method!=='POST'||req.headers.get('Origin')!==url.origin||req.headers.get('Content-Type')!=='application/json'||!req.body||Number(req.headers.get('content-length'))>2048)return new Response(null,{status:403})
 const reader=req.body.getReader(),buf=new Uint8Array(2048)
 let size=0
 while(true){
  const {done,value}=await reader.read()
  if(done)break
  if(size+value.length>buf.length){reader.cancel().catch(()=>{});return new Response(null,{status:413})}
  buf.set(value,size);size+=value.length
 }
 return env.SCHOOL.get(env.SCHOOL.idFromName('mathquest-62')).fetch(new Request(req.url,{method:'POST',headers:req.headers,body:buf.slice(0,size)}))
}}
async function derive(pass,salt){
 const enc=new TextEncoder(),k=await crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveBits'])
 return crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',iterations:100000,salt:enc.encode(salt)},k,256)
}
export class School{
 constructor(ctx,env){
 this.env=env
 let sql=ctx.storage.sql
 this.all=(q,...p)=>sql.exec(q,...p).toArray()
 this.one=(...a)=>this.all(...a)[0]
 this.all('CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,login TEXT UNIQUE,alias TEXT UNIQUE,salt TEXT,pass BLOB,locked INTEGER DEFAULT 0)')
 this.all('CREATE TABLE IF NOT EXISTS scores(uid INTEGER,g INTEGER,points INTEGER,wins INTEGER,games INTEGER,PRIMARY KEY(uid,g))')
 this.all('CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,uid INTEGER,expires INTEGER)')
 this.game=arena((m,w)=>ctx.storage.transactionSync(()=>{
 for(let [i,p] of m.players.entries())this.all('INSERT INTO scores VALUES(?,?,?,?,1) ON CONFLICT(uid,g) DO UPDATE SET points=points+excluded.points,wins=wins+excluded.wins,games=games+1',p.id,m.grade,p.right+(w===i?3:w===-1&&p.right?1:0),Number(w===i))
 }))
 this.counts=new Map;this.until=0;this.cache=new Map
 }
 async fetch(req){
 let h=new Headers(headers)
 try{
 const d=await req.json(),{op}=d,t=Date.now(),{all,one,game,cache}=this
 if(t>=this.until){this.counts.clear();this.until=t+60000;cache.clear();all('DELETE FROM sessions WHERE expires<=?',t)}
 const limit=(k,n)=>{let a=this.counts.get(k)||0;check(a<n,'Thử lại sau một phút.');this.counts.set(k,a+1)}
 const token=(req.headers.get('Cookie')||'').match(/(?:^|; *)mq62=([a-f0-9]+)/)?.[1]||''
 const admin=u=>u.alias===this.env.MQ_ADMIN_ALIAS
 const info=u=>({alias:u.alias,admin:admin(u),inGame:game.active.has(u.id)})
 const invalidate=id=>{all('DELETE FROM sessions WHERE uid=?',id);cache.clear();game.leave(id,t)}
 const send=result=>Response.json({result},{headers:h})
 const ip=req.headers.get('CF-Connecting-IP')||'local'
 if(op==='register'||op==='login'){
 limit('ip'+ip,30)
 let login=String(d.login||'').trim().toLowerCase(),pass=d.password
 check(/^[a-z0-9_]{4,24}$/.test(login)&&typeof pass==='string'&&pass.length>=10&&pass.length<=100,'Tên 4–24 ký tự a-z, số, _. Mật khẩu 10–100 ký tự.')
 limit('login'+login,8)
 let u=one('SELECT * FROM users WHERE login=?',login),salt=u?.salt||hex(16),hash=await derive(pass,salt)
 if(op==='register'){
 check(!u,'Tên đã có người dùng.')
 u=one('INSERT INTO users(login,alias,salt,pass) VALUES(?,?,?,?) RETURNING id,alias',login,'May-'+hex(5),salt,hash)
 }else check(u&&crypto.subtle.timingSafeEqual(hash,u.pass)&&one('SELECT id FROM users WHERE id=? AND salt=? AND locked=0',u.id,salt),'Đăng nhập không thành công.')
 let key=hex(32)
 all('DELETE FROM sessions WHERE token=?',token);cache.delete(token)
 all('INSERT INTO sessions VALUES(?,?,?)',key,u.id,t+86400000)
 h.set('Set-Cookie','mq62='+key+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=86400')
 return send(info(u))
 }
 let u=cache.get(token)
 if(!u||t>=u.expires){u=token&&one('SELECT id,alias,expires FROM users JOIN sessions ON users.id=uid WHERE token=? AND expires>? AND locked=0',token,t);if(u)cache.set(token,u)}
 if(op==='me')return send(u?info(u):null)
 check(u,'Vui lòng đăng nhập lại.')
 limit('rpc'+u.id,1100)
 if(op==='logout'){game.leave(u.id,t);all('DELETE FROM sessions WHERE token=?',token);cache.delete(token);h.set('Set-Cookie','mq62=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0');return send(true)}
 if(op==='password'){
 limit('pass'+u.id,5)
 check(typeof d.old==='string'&&typeof d.password==='string'&&d.password.length>=10&&d.password.length<=100,'Mật khẩu mới cần 10–100 ký tự.')
 let old=one('SELECT salt,pass FROM users WHERE id=?',u.id),salt=hex(16)
 check(crypto.subtle.timingSafeEqual(old.pass,await derive(d.old,old.salt)),'Mật khẩu cũ chưa đúng.')
 check(one('UPDATE users SET pass=?,salt=? WHERE id=? AND salt=? AND locked=0 RETURNING id',await derive(d.password,salt),salt,u.id,old.salt),'Đăng nhập lại.')
 invalidate(u.id);return send(true)
 }
 if(op==='users'&&admin(u))return send(all('SELECT id,alias,locked FROM users ORDER BY id DESC LIMIT 50 OFFSET ?',Number.isSafeInteger(d.offset)&&d.offset>=0?d.offset:0))
 if(op==='lock'&&admin(u)&&Number.isSafeInteger(d.id)&&u.id!==d.id){all('UPDATE users SET locked=? WHERE id=?',Number(!!d.locked),d.id);invalidate(d.id);return send(true)}
 if(op==='rank'&&Number.isInteger(d.grade)&&d.grade>=1&&d.grade<=12)return send(all('SELECT alias,points,wins,games FROM scores JOIN users ON users.id=uid WHERE g=? AND locked=0 AND points>0 ORDER BY points DESC,wins DESC,games,alias LIMIT 50',d.grade))
 check(['create','join','leave','sync'].includes(op),'Lệnh không hợp lệ.')
 if(['create','join'].includes(op))limit('room'+u.id,18)
 return send(game.handle(u,d,t))
 }catch(e){return Response.json({error:e.cause==='user'?e.message:'Không xử lý được yêu cầu. Hãy thử lại.'},{status:400,headers:h})}
 }
}
function build(g,i,n,d){
let u=n%5+2,v=(n*3+1+Math.floor(n/5))%5+2,a=u+4*d,b=v+2*d,k=d+2,h=d===0?2:d===1?5:10,m=2+n%3,t=u+10*d,z=d?b:0;
if(g===9&&i===2)b=a+k;
let Q=(title,answer,rule,step,hint=rule,unit=1)=>({title,answer,rule,step,hint,unit});
let sum=(x,y)=>Q(x+' + '+y,x+y,'Cộng các đơn vị rồi cộng các chục.','Tách '+y+' thành '+(y-y%10)+' và '+y%10+'. Cộng lần lượt vào '+x+'.');
let minus=(x,y)=>Q(x+' − '+y,x-y,'Trừ lần lượt từng phần của số cần bớt.','Từ '+x+' bớt '+(y-y%10)+', còn '+(x-y+y%10)+'. Bớt tiếp '+y%10+'.');
let mult=(x,y)=>Q(x+' × '+y,x*y,'Phép nhân biểu diễn các nhóm bằng nhau.','Có '+y+' nhóm, mỗi nhóm '+x+'. Tính '+x+' × '+y+'.','Thử cộng '+x+' lặp lại '+y+' lần.');
let percent=(x,y)=>Q(x+'% của '+y+' là bao nhiêu?',x*y/100,'Một phần trăm là một phần trong một trăm phần bằng nhau.',y+' : 100 × '+x+' = '+x*y/100+'.','Tìm 1% trước.');
let ratio=(x,y)=>Q('Có '+x+' lần được chọn trong '+y+' lần thử. Tính tỉ lệ theo %.',x*100/y,'Chia số lần xuất hiện cho tổng số lần rồi nhân 100%.',x+' : '+y+' × 100% = '+x*100/y+'%.','Mẫu số là tổng số lần thử.');
let f=(x,y)=>x+' × '+y;
if(d===2)switch(g*10+i){
case 10:return Q('Điền số còn thiếu: '+(t-1)+', …, '+(t+1)+', '+(t+2),t,'Hai số đếm liền nhau hơn kém nhau 1.','Đếm thêm 1 từ '+(t-1)+'.');
case 11:return Q('Có '+t+' viên bi, được thêm 12 rồi thêm 1. Có mấy viên?',t+13,'Thêm vào thì cộng.','Cộng '+t+' với 12 rồi đếm thêm 1.');
case 12:return Q('Có '+(t+13)+' bút, tặng 11 rồi tặng 2. Còn mấy bút?',t,'Bớt đi thì trừ.','Bớt 11 còn '+(t+2)+'. Bớt tiếp 2.');
case 20:return Q('Có '+t+' vé đỏ, số vé xanh nhiều hơn 8. Tổng cộng mấy vé?',2*t+8,'Tìm số vé xanh rồi cộng với số vé đỏ.','Có '+(t+8)+' vé xanh. Cộng thêm '+t+' vé đỏ.');
case 31:return Q('Chia đều '+(b*u+v)+' bánh vào '+u+' hộp sau khi lấy ra '+v+' bánh. Mỗi hộp mấy bánh?',b,'Bớt trước, chia sau.','Còn '+b*u+' bánh. Chia cho '+u+'.');
case 33:return Q('Sân hình chữ nhật dài '+(a+5)+' m, rộng '+b+' m. Chừa cổng 2 m, cần mấy mét rào?',2*(a+5+b)-2,'Lấy chu vi trừ phần chừa cổng.','Chu vi là '+2*(a+5+b)+' m. Bớt 2 m.');
case 41:return Q('Trung bình của ba số là '+t+'. Hai số đầu là '+a+' và '+b+'. Số cuối?',3*t-a-b,'Từ trung bình tìm tổng rồi trừ hai số đã biết.','Tổng là '+3*t+'. Trừ '+a+' và '+b+'.');
case 51:return Q('Giảm 20% còn '+8*a+' nghìn đồng. Giá ban đầu mấy nghìn?',10*a,'Giá sau giảm bằng 80% giá gốc.','Lấy '+8*a+' chia cho 80 rồi nhân 100.');
case 55:return Q('Xe đi '+a*2+' km trong 2 giờ rồi đi '+3*b+' km trong 3 giờ. Vận tốc trung bình cả chuyến (km/h) bằng bao nhiêu?',(2*a+3*b)/5,'Chia tổng quãng đường cho tổng thời gian.','Tổng quãng đường là '+(2*a+3*b)+' km. Chia cho 5 giờ.');
case 63:return Q('Một số tăng 25% thành '+5*a+'. Tìm số đó.',4*a,'Giá trị mới bằng 125% số cũ.','Chia '+5*a+' cho 1,25.');
case 70:return Q('Nhiệt độ là −'+a+'°C, tăng '+(a+b)+'°C rồi giảm '+(b+u)+'°C. Cuối cùng là bao nhiêu °C?',-u,'Tăng thì cộng, giảm thì trừ.','Sau khi tăng là '+b+'°C. Trừ tiếp '+(b+u)+'.');
case 75:return Q('Tam giác có hai góc bằng nhau. Góc còn lại bằng '+2*a+'°. Mỗi góc bằng nhau có số đo bao nhiêu độ?',90-a,'Hai góc bằng nhau chia đều phần còn lại của 180°.','Lấy 180 trừ '+2*a+' rồi chia cho 2.');
case 84:return Q('Cạnh huyền dài '+5*a+', một cạnh góc vuông dài '+3*a+'. Cạnh còn lại dài bao nhiêu?',4*a,'Lấy bình phương cạnh huyền trừ bình phương cạnh đã biết.','Hiệu hai bình phương là '+16*a*a+'. Lấy căn bậc hai số học.');
case 92:return Q('Hai nghiệm của x² − '+(a+b)+'x + '+a*b+' = 0 có tổng bình phương bằng bao nhiêu?',a*a+b*b,'Tổng bình phương bằng bình phương của tổng trừ hai lần tích.','Theo Viète, tổng là '+(a+b)+', tích là '+a*b+'. Tính '+(a+b)+'² − 2 × '+a*b+'.');
case 103:return Q('Từ '+(a+2)+' bạn chọn nhóm 3 có một bạn đã chỉ định. Có mấy cách?',a*(a+1)/2,'Giữ bạn đã chỉ định rồi chọn hai bạn còn lại.','Chọn 2 trong '+(a+1)+' bạn. Tính '+(a+1)+' × '+a+' : 2.');
case 110:return Q('Cấp số cộng có u₁ = '+a+', công sai 4. Tính tổng '+b+' số hạng đầu.',b*(a+2*(b-1)),'Tổng bằng số số hạng nhân trung bình của số đầu và số cuối.','Số cuối là '+(a+4*(b-1))+'. Cộng với '+a+', chia 2 rồi nhân '+b+'.');
case 120:return Q('Tìm giá trị cực tiểu của y = x³ − '+3*a*a+'x.',-2*a**3,'Tìm điểm đạo hàm đổi dấu từ âm sang dương, rồi thay vào hàm số.','Đạo hàm bằng 3x² − '+3*a*a+'. Cực tiểu tại x = '+a+'. Thay vào y.');
}
switch(g*10+i){
case 10:return Q('Số liền sau '+(u+40*d)+' là số nào?',u+40*d+1,'Đếm thêm một để đến số liền sau.',(u+40*d)+' + 1 = '+(u+40*d+1)+'.');
case 11:return sum(20*d+u,10*d+2);
case 12:return minus(u+3+40*d,2+10*d);
case 13:return Q(u+' chục và '+(d===0?0:d===1?v:9)+' đơn vị là số nào?',10*u+(d===0?0:d===1?v:9),'Một chục có mười đơn vị.',u+' chục là '+10*u+'. Cộng thêm các đơn vị.');
case 14:return Q('Bút dài '+(t+2)+' cm, tẩy dài 2 cm. Bút dài hơn mấy cm?',t,'Muốn biết dài hơn bao nhiêu, lấy số lớn trừ số bé.',(t+2)+' − 2 = '+t+' cm.');
case 15:return Q('Bây giờ là '+u+' giờ sáng. Sau '+(1+d)+' giờ nữa là mấy giờ?',u+1+d,'Mỗi giờ trôi qua, kim ngắn tiến thêm một số.','Đếm từ '+u+' thêm '+(1+d)+' bước.');
case 20:return sum(8+20*d,u+1+10*d);
case 21:return minus(11+30*d,u+10*d);
case 22:return d===2?Q('Có '+u+' túi, mỗi túi 5 viên bi. Thêm 2 viên rời. Tổng có mấy viên?',5*u+2,'Tính số bi trong túi trước rồi cộng phần rời.',u+' × 5 + 2 = '+(5*u+2)+'.'):mult(h,u+2*d);
case 23:{let x=d?5:2,y=u+2*d;return Q('Chia đều '+x*y+' quả cho '+x+' bạn. Mỗi bạn có mấy quả?',y,'Chia đều là tìm số phần tử trong mỗi nhóm.',x*y+' : '+x+' = '+y+'. Kiểm tra bằng phép nhân.')}
case 24:return Q(u+' dm'+(d?' '+(v+d)+' cm':'')+' bằng bao nhiêu cm?',u*10+(d?v+d:0),'Một đề-xi-mét bằng 10 cm.','Đổi '+u+' dm thành '+u*10+' cm rồi cộng số cm còn lại.');
case 25:return Q('Tổ A đọc '+t+' quyển, tổ B đọc '+v+' quyển.'+(d===2?' Tổ C đọc 8 quyển.':'')+' Tất cả đọc mấy quyển?',t+v+(d===2?8:0),'Tính tổng bằng cách cộng số quyển của các tổ.',t+' + '+v+(d===2?' + 8':'')+'.');
case 30:return mult(d===2?u+12:u+2,v+d);
case 31:return Q(((u+1)*b*10)+' : '+(u+1),10*b,'Tìm số mà khi nhân với số chia thì được số bị chia.','Lấy '+(u+1)*b*10+' rồi chia cho '+(u+1)+'.');
case 32:return Q('Lan có '+a+' nhãn vở. An có gấp '+k+' lần Lan. '+(d===2?'Cả hai':'An')+' có bao nhiêu nhãn?',a*(k+(d===2?1:0)),'Gấp lên nhiều lần thì dùng phép nhân.','An có '+a*k+' nhãn.'+(d===2?' Cộng thêm '+a+' nhãn của Lan.':''));
case 33:return Q('Hình chữ nhật có hai cạnh kề dài '+a+' cm và '+b+' cm. Chu vi bao nhiêu cm?',2*(a+b),'Chu vi hình chữ nhật bằng tổng hai kích thước nhân 2.','('+a+' + '+b+') × 2 = '+2*(a+b)+'.');
case 34:return Q('Hình chữ nhật kích thước '+a+' cm × '+b+' cm. Diện tích bao nhiêu cm²?',a*b,'Diện tích bằng chiều dài nhân chiều rộng cùng đơn vị.',f(a,b)+' = '+a*b+'.');
case 35:return Q('Mua '+a+' bút giá '+k+' nghìn đồng mỗi chiếc, đưa 100 nghìn. Nhận lại mấy nghìn?',100-a*k,'Tiền trả lại bằng tiền đưa trừ tiền mua.','Tiền mua là '+a*k+' nghìn. Lấy 100 trừ '+a*k+'.');
case 40:return mult((100+d*1000)+a,b);
case 41:return Q('Trung bình cộng của '+[t,t+k,t+2*k].join(', ')+' là bao nhiêu?',t+k,'Cộng các giá trị rồi chia cho số giá trị.','Tổng bằng '+3*(t+k)+'. Chia tổng cho 3.');
case 42:return Q('Tính '+(1+d)+'/'+(a+3)+' của '+((a+3)*b)+'.',(1+d)*b,'Chia cho mẫu số rồi nhân với tử số.',(a+3)*b+' : '+(a+3)+' × '+(1+d)+'.');
case 43:return Q('Hai số có tổng '+(2*t+b)+' và hiệu '+b+'. Tìm số bé.',t,'Số bé bằng tổng trừ hiệu rồi chia 2.','Bỏ phần hơn '+b+' thì còn '+2*t+', bằng hai lần số bé.');
case 44:return Q('Hình thoi có hai đường chéo '+2*a+' cm và '+b+' cm. Diện tích bao nhiêu cm²?',a*b,'Diện tích hình thoi bằng nửa tích hai đường chéo.',2*a+' × '+b+' : 2 = '+a*b+'.');
case 45:return Q(a+' m² và '+b+' dm² bằng mấy dm²?',100*a+b,'Một mét vuông bằng 100 đề-xi-mét vuông.',a+' × 100 + '+b+'.');
case 50:return Q('Tính '+a+',5 + '+b+',5',a+b+1,'Đặt dấu phẩy thẳng cột rồi cộng.','Hai phần 0,5 tạo thành 1. Cộng '+a+' + '+b+' + 1.');
case 51:return percent(5*k,20*a);
case 52:return Q('Tam giác đáy '+2*a+' cm, chiều cao tương ứng '+b+' cm. Diện tích bao nhiêu cm²?',a*b,'Diện tích tam giác bằng đáy nhân chiều cao rồi chia 2.',f(2*a,b)+' : 2 = '+a*b+'.');
case 53:return Q('Hình thang có hai đáy '+a+' m và '+(a+2*k)+' m, cao '+b+' m. Diện tích bao nhiêu m²?',(a+k)*b,'Lấy trung bình cộng hai đáy nhân chiều cao.','Trung bình hai đáy là '+(a+k)+' m. Nhân với '+b+'.');
case 54:return Q('Hộp chữ nhật dài '+(a+5)+' cm, rộng '+b+' cm, cao '+k+' cm. Thể tích bao nhiêu cm³?',(a+5)*b*k,'Thể tích hình hộp chữ nhật bằng diện tích đáy nhân chiều cao.','Đáy có diện tích '+(a+5)*b+' cm². Nhân với '+k+'.');
case 55:return Q('Xe đi '+((a+20)*k)+' km trong '+k+' giờ. Vận tốc trung bình bao nhiêu km/h?',a+20,'Vận tốc trung bình bằng quãng đường chia thời gian.',(a+20)*k+' : '+k+' = '+(a+20)+'.');
case 60:return Q('Từ 1 đến '+(a*k+1)+' có bao nhiêu số chia hết cho '+k+'?',a,'Các bội dương của một số cách nhau đúng số đó.','Bội cuối là '+a*k+'. Chia số này cho '+k+'.');
case 61:return Q('−'+a+' − '+b+' + '+(d*4),-a-b+d*4,'Trừ số dương là dịch sang trái trên trục số.','Đi từ −'+a+' sang trái '+b+' đơn vị rồi sang phải '+4*d+'.');
case 62:return Q('Viết 1/'+a+' + '+v+'/'+(k*a)+' với mẫu '+k*a+'. Tử số là bao nhiêu?',k+v,'Quy đồng rồi cộng các tử số.','Nhân tử và mẫu phân số đầu với '+k+'. Tử mới là '+k+' + '+v+'.');
case 63:return percent(10*k,10*a);
case 64:return Q('M là trung điểm AB dài '+2*a+' cm. Nối dài AM qua M thêm '+z+' cm. Đoạn mới dài mấy cm?',a+z,'Trung điểm chia đoạn thẳng thành hai phần bằng nhau.','AM bằng '+a+' cm. Cộng thêm '+z+' cm.');
case 65:return ratio(a,[20,50,100][d]);
case 70:return Q('−'+a+' + '+(a+b)+' − '+d,b-d,'Hai số trái dấu triệt tiêu phần có cùng độ lớn.','Bù '+a+' để về 0. Còn '+b+' rồi trừ '+d+'.');
case 71:{let den=k*a;return Q('Tính 1/'+a+' + '+(d+1)+'/'+den,(k+d+1)+'/'+den,'Quy đồng rồi cộng tử số, giữ mẫu chung.','Đổi 1/'+a+' thành '+k+'/'+den+'. Cộng '+k+' với '+(d+1)+'.','Chọn mẫu chung '+den+'.')}
case 72:return Q('Tính '+k+'x + '+b+' khi x = '+a,k*a+b,'Thay biến bằng giá trị đã biết, thực hiện phép nhân trước.',f(k,a)+' + '+b+'.');
case 73:return Q('Tính '+u+'²'+(d===0?'':d===1?' × '+u:' × '+u+'²'),u**k,'Khi nhân hai lũy thừa cùng cơ số, cộng các số mũ.','Nhân '+k+' thừa số cùng bằng '+u+'.');
case 74:return Q(k+' cuốn vở giá '+k*a+' nghìn đồng. '+(k+b)+' cuốn giá mấy nghìn?',a*(k+b),'Hai đại lượng tỉ lệ thuận có tỉ số không đổi.','Mỗi cuốn giá '+a+' nghìn. Nhân với '+(k+b)+'.');
case 75:{let p=20+a*3,q=40+b*2;return Q('Tam giác có hai góc '+p+'° và '+q+'°. Góc còn lại bao nhiêu độ?',180-p-q,'Tổng ba góc trong tam giác bằng 180°.','Hai góc đã biết cộng được '+(p+q)+'°. Lấy 180 trừ '+(p+q)+'.')}
case 80:return Q('Trong (x + '+a+')², hệ số của x là bao nhiêu?',2*a,'Bình phương một tổng có số hạng giữa là hai lần tích.','Số hạng giữa là 2 × x × '+a+'.');
case 81:return Q('Thu gọn '+(a+b)+'x² − '+b+'x² + '+k+'x. Hệ số của x² là bao nhiêu?',a,'Chỉ cộng trừ các đơn thức đồng dạng.','Lấy '+(a+b)+' trừ '+b+'. Số hạng chứa x không ảnh hưởng.');
case 82:return Q('Tìm x biết '+(k+d)+'x + '+b+' = '+(d?d+'x + ':'')+(k*a+b),a,'Chuyển các hạng tử chứa x về cùng một vế.','Rút gọn được '+k+'x = '+k*a+'. Chia hai vế cho '+k+'.');
case 83:return Q('Với y = '+k+'x − '+b+', tìm y khi x = '+a,k*a-b,'Thay hoành độ x để tìm tung độ y.',f(k,a)+' − '+b+'.');
case 84:return Q('Tam giác vuông có hai cạnh góc vuông '+3*a+' và '+4*a+'. Cạnh huyền dài bao nhiêu?',5*a,'Bình phương cạnh huyền bằng tổng bình phương hai cạnh góc vuông.','Tổng hai bình phương là '+25*a*a+'. Lấy căn bậc hai dương.');
case 85:return Q('Rút ngẫu nhiên 1 thẻ từ các thẻ ghi 1 đến '+(a*k)+'. Xác suất gặp bội của '+a+' là 1/n. Tìm n.',a,'Khi các kết quả đồng khả năng, chia số trường hợp thuận lợi cho tổng số trường hợp.','Có '+k+' bội trong '+a*k+' thẻ. Rút gọn phân số.');
case 90:return Q('√'+(a*a)+' + √'+(b*b),a+b,'Căn bậc hai số học là căn không âm.','Hai căn lần lượt là '+a+' và '+b+'.');
case 91:return Q('Tìm x nếu x + y = '+(a+b)+' và '+k+'x − y = '+(k*a-b)+'.',a,'Cộng hai phương trình để khử y.','Ta được '+(k+1)+'x = '+(k+1)*a+'. Chia cho '+(k+1)+'.');
case 92:return Q('Tích hai nghiệm của x² − '+(a+b)+'x + '+a*b+' = 0 là bao nhiêu?',a*b,'Theo Viète, tích hai nghiệm bằng hệ số tự do chia hệ số bậc hai.','Hệ số bậc hai bằng 1 nên tính '+a*b+' : 1.');
case 93:return Q('Số nguyên nhỏ nhất thỏa '+k+'x − '+b+' > '+(k*a-b)+' là bao nhiêu?',a+1,'Chia cả hai vế cho số dương thì giữ nguyên chiều bất phương trình.','Rút gọn được x > '+a+'. Chọn số nguyên kế tiếp.');
case 94:return Q('Đường tròn bán kính '+a+' cm có diện tích hình tròn là nπ cm². Tìm n.',a*a,'Diện tích hình tròn bằng π nhân bình phương bán kính.','Hệ số của π là '+a+'².');
case 95:return ratio(a,[20,50,100][d]);
case 100:return Q('A có '+(a+k)+' phần tử, B có '+(b+k)+', phần chung có '+k+'. Hợp có bao nhiêu phần tử?',a+b+k,'Cộng số phần tử hai tập rồi trừ số phần tử giao.','Phần chung được đếm hai lần. Tính '+(a+k)+' + '+(b+k)+' − '+k+'.');
case 101:return Q('Tìm hoành độ đỉnh của y = '+k+'x² − '+(2*k*a)+'x + '+b,a,'Hoành độ đỉnh của parabol y = ax² + bx + c là −b/(2a).','Tính '+(2*k*a)+' chia cho '+(2*k)+'.');
case 102:return Q('A('+a+'; '+b+'), B('+(a+k)+'; '+(b+u)+'). Tổng hai tọa độ của vectơ AB là bao nhiêu?',k+u,'Lấy tọa độ điểm cuối trừ tọa độ điểm đầu.','Vectơ AB có tọa độ ('+k+'; '+u+'). Cộng hai thành phần.');
case 103:return Q('Có bao nhiêu cách chọn 2 bạn từ '+(a+1)+' bạn?',a*(a+1)/2,'Chọn 2 không xét thứ tự nên chia số cặp có thứ tự cho 2.','Có '+(a+1)+' × '+a+' cặp có thứ tự. Mỗi cặp bị đếm hai lần.');
case 104:return Q('Khoảng cách từ O tới P('+3*a+'; '+4*a+') bằng bao nhiêu?',5*a,'Khoảng cách đến gốc bằng căn của tổng bình phương các tọa độ.','Lấy căn bậc hai số học của '+25*a*a+'.');
case 105:return Q('Tìm trung vị của '+[a+4,a-1,a+2,a-2,a].join('; '),a,'Sắp xếp tăng dần và chọn phần tử giữa khi số quan sát lẻ.','Sau khi sắp xếp, có hai số nhỏ hơn '+a+' và hai số lớn hơn.');
case 110:return Q('Cấp số cộng có u₁ = '+a+', công sai '+k+'. Tìm số hạng thứ '+b+'.',a+(b-1)*k,'Từ số hạng đầu tới số hạng thứ n có n − 1 bước.','Tính '+a+' + '+(b-1)+' × '+k+'.');
case 111:return Q('Cấp số nhân có u₁ = '+a+', công bội '+k+'. Tìm số hạng thứ '+(k+1)+'.',a*k**k,'Số hạng thứ n bằng số hạng đầu nhân công bội mũ n − 1.','Nhân '+a+' với '+k+' liên tiếp '+k+' lần.');
case 112:return Q('Tính lôgarit cơ số '+k+' của '+k**(u+d),u+d,'Lôgarit là số mũ cần tìm khi biết cơ số và kết quả.','Nhân các thừa số '+k+' cho tới khi được '+k**(u+d)+'. Đếm số thừa số.');
case 113:return Q('Khi n tiến tới vô cực, ('+a*k+'n + '+b+') / ('+k+'n + 1) tiến tới số nào?',a,'Chia tử và mẫu cho n để xét giới hạn.','Các số hạng chứa 1/n tiến về 0. Tính '+a*k+' : '+k+'.');
case 114:return Q('Cho f(x) = '+k+'x² + '+b+'x. Tìm f′('+a+').',2*k*a+b,'Đạo hàm của x² bằng 2x. Đạo hàm của x bằng 1.','Thay x = '+a+' vào '+2*k+'x + '+b+'.');
case 115:return Q('Hai biến cố độc lập có xác suất '+5*a+'% và '+20*k+'%. Xác suất cả hai xảy ra bằng bao nhiêu %?',a*k,'Nhân xác suất của hai biến cố độc lập.','Tính '+5*a+' × '+20*k+' : 100 để được số phần trăm.');
case 120:return Q('Hàm y = x³ − '+3*a*a+'x đạt cực tiểu tại x bằng bao nhiêu?',a,'Điểm cực tiểu xuất hiện khi đạo hàm đổi dấu từ âm sang dương.','Đạo hàm 3x² − '+3*a*a+' có hai nghiệm đối nhau. Chọn nghiệm dương.');
case 121:return Q('F′(x) = '+2*k+'x, F(0) = '+b+'. Tính F('+a+').',k*a*a+b,'Nguyên hàm của 2kx có dạng kx² + C.','Từ F(0) suy ra C = '+b+'. Thay x = '+a+' vào '+k+'x² + '+b+'.');
case 122:return Q('Tính tích phân của '+2*k+'x từ '+d+' đến '+a+'.',k*(a*a-d*d),'Lấy giá trị nguyên hàm ở cận trên trừ giá trị ở cận dưới.','Dùng nguyên hàm '+k+'x². Tính '+k+' × ('+a+'² − '+d+'²).');
case 123:return Q('Tính tích vô hướng của ('+a+'; '+b+'; '+k+') và ('+k+'; 1; −1).',a*k+b-k,'Nhân các tọa độ tương ứng rồi cộng lại.',f(a,k)+' + '+b+' − '+k+'.');
case 124:return Q('Khoảng cách từ O đến mặt phẳng 3x + 4y − '+5*a+' = 0 là bao nhiêu?',a,'Thế tọa độ điểm vào vế trái, lấy trị tuyệt đối và chia cho độ dài vectơ pháp tuyến.','Pháp tuyến (3; 4; 0) dài 5. Chia '+5*a+' cho 5.');
case 125:return Q('Trong 120 học sinh, có '+[20,50,100][d]+' bạn chơi cờ, trong đó '+a+' bạn biết bơi. Chọn ngẫu nhiên một bạn biết rằng bạn đó chơi cờ. Xác suất biết bơi bằng bao nhiêu %?',a*100/[20,50,100][d],'Khi đã biết điều kiện, chỉ xét nhóm thỏa điều kiện.','Lấy '+a+' chia cho '+[20,50,100][d]+' rồi nhân 100%.');
}}
function fmt(n){return typeof n==='number'?String(+n.toFixed(5)).replace('.',','):String(n)}
function problem(i,n,difficulty,grade){
let p=build(grade,i,n,difficulty),e=build(grade,i,n+1,difficulty);
if(p.title===e.title)e=build(grade,i,n+2,difficulty);p.extra='Ví dụ khác. '+e.title+' → '+e.step+' Đáp án '+fmt(e.answer)+'.';
let ans=p.answer,opts=[fmt(ans)],delta=Number.isInteger(ans)?1:0.2;
for(let offset of [1,-1,2,-2,3,4]){
if(opts.length===4)break;
let x=typeof ans==='string'?(Number(ans.split('/')[0])+offset)+'/'+ans.split('/')[1]:fmt(ans+delta*offset);
if(!opts.includes(x))opts.push(x)
}
p.answer=opts[0];p.options=opts;if(p.hint===p.rule)p.hint='Nhớ nhé. '+p.rule;return p
}

function arena(award){
 const rooms=new Map,active=new Map
 function slot(u,i,t){return {id:u.id,name:u.alias,x:i?2.6:-2.6,z:0,hp:4,energy:0,right:0,last:t,dx:0,dz:0,seq:0,cd:0,choice:null}}
 function next(m,t){
  let p=problem((m.start+m.round)%6,rand(25),m.level,m.grade)
  for(let i=3;i;i--){let j=rand(i+1);[p.options[i],p.options[j]]=[p.options[j],p.options[i]]}
  m.q={title:p.title,options:p.options};m.solution=p.options.indexOf(p.answer);m.step=p.step
  m.round++;m.show=false;m.until=t+35000;m.players.forEach(p=>p.choice=null)
 }
 function end(m,t,win=null){
  if(m.phase==='end')return
  m.phase='end';m.win=win;m.expires=t+90000
  if(win!==null)try{award(m,win)}catch{m.win=null;m.failed=true}
 }
 function leave(id,t){
  let m=active.get(id);if(m){end(m,t);active.delete(id)}
 }
 function advance(m,t){
  if(m.phase!=='play'){
   if(t>=m.expires){rooms.delete(m.code);for(let p of m.players)if(active.get(p.id)===m)active.delete(p.id)}
   return
  }
  if(m.players.some(p=>t-p.last>30000))return end(m,t)
  let [a,b]=m.players
  for(let left=Math.min(650,t-m.time);left>0;left-=32){
   let dt=Math.min(32,left)/1000
   m.players.forEach((p,i)=>{
    if(t-p.last>450)return
    let d=dt*3.7/Math.max(1,Math.hypot(p.dx,p.dz))
    p.x=Math.min(i?3.6:-.55,Math.max(i ? .55:-3.6,p.x+d*p.dx))
    p.z=Math.min(2,Math.max(-2,p.z+d*p.dz))
   })
   m.balls=m.balls.filter(f=>{
    let p=m.players[1-f.i];f.x+=(f.i?-4.6:4.6)*dt
    if(Math.abs(p.x-f.x)<.29&&Math.abs(p.z-f.z)<.48){p.hp=Math.max(0,p.hp-1);return false}
    return Math.abs(f.x)<4.4
   })
   if(!a.hp||!b.hp)return end(m,t,a.hp===b.hp?-1:a.hp>b.hp?0:1)
  }
  m.time=t
  if(!m.show&&(t>=m.until||m.players.every(p=>p.choice!==null))){m.show=true;m.until=t+(m.round===6?6000:3500)}
  else if(m.show&&t>=m.until){
   if(m.round<6)next(m,t)
   else{let diff=a.hp-b.hp||a.right-b.right;end(m,t,!diff?-1:diff>0?0:1)}
  }
 }
 let swept=0
 function handle(u,d,t){
  if(t-swept>5000){for(let r of rooms.values())advance(r,t);swept=t}
  let {op,grade,level}=d,m=active.get(u.id)
  if(op==='leave'){leave(u.id,t);return true}
  if(op==='create'||op==='join'){
   check(!m,'Hãy rời phòng cũ trước.')
   if(op==='create'){
    check(Number.isInteger(grade)&&grade>=1&&grade<=12&&[0,1,2].includes(level),'Kiểm tra lớp và độ khó.')
    let code=hex(4).toUpperCase();check(!rooms.has(code),'Thử tạo lại phòng.')
    m={code,grade,level,players:[slot(u,0,t)],phase:'wait',start:rand(6),round:0,balls:[],expires:t+300000}
    rooms.set(code,m)
   }else{
    m=rooms.get(String(d.code).trim().toUpperCase())
    check(m&&m.phase==='wait'&&m.expires>t&&t-m.players[0].last<10000,'Phòng không còn trống hoặc chủ phòng đã rời mạng.')
    m.players.push(slot(u,1,t));m.phase='play';m.time=t;next(m,t)
   }
   active.set(u.id,m)
  }
  if(!m)return null
  advance(m,t);if(!active.has(u.id))return null
  let me=m.players.findIndex(p=>p.id===u.id),p=m.players[me]
  if(m.phase==='play'&&d.code===m.code&&Number.isSafeInteger(d.seq)&&d.seq>p.seq){
   p.seq=d.seq;p.dx=[-1,0,1].includes(d.dx)?d.dx:0;p.dz=[-1,0,1].includes(d.dz)?d.dz:0
   if(!m.show&&p.choice===null&&m.round===d.round&&[0,1,2,3].includes(d.choice)){
    p.choice=d.choice;if(p.choice===m.solution){p.right++;p.energy=Math.min(3,p.energy+1)}
   }
   if(d.fire===true&&p.energy&&t>=p.cd){p.cd=t+600;p.energy--;m.balls.push({x:p.x,z:p.z,i:me})}
  }
  p.last=t
  return {code:m.code,phase:m.phase,grade:m.grade,level:m.level,me,players:m.players.map(({name,x,z,hp,energy,right})=>({name,x,z,hp,energy,right})),balls:m.balls,round:m.round,q:m.q,choice:p.choice,answer:m.show?m.solution:null,step:m.show?m.step:null,left:Math.max(0,Math.ceil(((m.until||m.expires)-t)/1000)),win:m.win,failed:m.failed}
 }
 return {handle,leave,active}
}