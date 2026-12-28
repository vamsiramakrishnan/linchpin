(function(){
var $=function(i){return document.getElementById(i)},all=function(s,r){return [].slice.call((r||document).querySelectorAll(s))};
var mq=matchMedia('(max-width:1080px),(max-aspect-ratio:1/1)'),still=matchMedia('(prefers-reduced-motion:reduce)');

/* Two compositions, same animal. Units are the drawing's own. */
var D={k:1,aw:86,S:[-420,392],SR:[424,388],py:300,
 idle:{Gx:-538,Gy:478,Fx:-600,Fy:415,Ex:524,Ey:520,Wx:592,Wy:452,A:7,O:-13,Tx:624,Ty:100,Ts:.52,Tr:7,M:0,L:0,Zx:-609,Zy:125,Zr:-3,Zs:1,Q:.9,G1:0,Cx:590,Cy:498,Cr:0,G3:0,R:0,Px:0,Py:0},
 up:{Tx:640,Ty:-420,Tr:60},
 hold:{Ex:566,Ey:470,Wx:690,Wy:596,A:-91,O:-13,Tx:245,Ty:596,Ts:1,Tr:-3,M:1,Q:1.2,L:-3,Px:.25,Py:.1},
 aim:{Ex:560,Ey:330,Wx:660,Wy:190,A:-161,O:-16,G1:1,Px:.35,Py:.1},
 push:{Ex:552,Ey:372,Wx:672,Wy:378,Cx:592,Cy:694,Cr:9,Px:.35,Py:.14},
 grab:{Ex:540,Ey:440,Wx:676,Wy:614,A:-90,O:-16,G3:1,R:0,Px:.3,Py:.14},
 lift:{Ex:552,Ey:424,Wx:642,Wy:486,A:-99,R:-24},
 drop:{L:38,Zx:-402,Zy:640,Zr:-8,Zs:.88,Q:0,Px:-.3,Py:.14},
 come:130,out:860,side:-578,pick:{Fx:-747,Fy:404,Gx:-556,Gy:470},far:1500,tuck:112,
 slab:[10,722,1],baby:[[162,724,1],[262,724,1.08],[360,724,1.18]],under:[262,752,22],decoy:1};
var U={k:.56,aw:40,S:[-226,214],SR:[226,220],py:300,
 idle:{Gx:-184,Gy:226,Fx:-130,Fy:230,Ex:186,Ey:229,Wx:132,Wy:234,A:6,O:-13,Tx:150,Ty:44,Ts:.27,Tr:6,M:0,L:0,Zx:-136,Zy:68,Zr:-3,Zs:.56,Q:.9,G1:0,Cx:142,Cy:544,Cr:0,G3:0,R:0,Px:0,Py:0},
 up:{Tx:150,Ty:-150,Tr:60},
 hold:{Ex:300,Ey:400,Wx:340,Wy:508,A:-91,O:-13,Tx:92,Ty:508,Ts:.54,Tr:-3,M:1,Q:1.2,L:-3,Px:.25,Py:.1},
 aim:{Ex:300,Ey:400,Wx:340,Wy:544,A:-90,O:-13,G1:1,Px:.35,Py:.1},
 push:{Wx:346,Wy:606,Cx:146,Cy:606,Cr:7,Px:.35,Py:.14},
 grab:{Ex:300,Ey:400,Wx:338,Wy:592,A:-90,O:-16,G3:1,R:0,Px:.3,Py:.14},
 lift:{Wx:322,Wy:510,A:-93,R:-25},
 drop:{L:38,Zx:-130,Zy:474,Zr:-8,Zs:.54,Q:0,Px:-.3,Py:.14},
 come:40,out:540,side:-262,pick:{Fx:-331,Fy:343,Gx:-236,Gy:280},far:420,tuck:56,
 slab:[8,606,.43],baby:[[72,607,.44],[114,607,.48],[156,607,.52]],under:[92,628,16],decoy:.46};
/* what only movement needs: where the body is, who holds what, lids, how far props have slid in */
[D,U].forEach(function(c){var i=c.idle,h=c.hold;function g(o){var x=o.Tx-o.Wx,y=o.Ty-o.Wy;return [Math.hypot(x,y),Math.atan2(y,x)*180/Math.PI-o.A]}var a=g(i),b=g(h);if(b[1]>0)b[1]-=360;c.grip=a.concat(b);
 c.idle=mix(c.idle,{X:0,Yb:0,Rb:0,Fa:-2,H:1,K:1,V:1,Bo:0,Bt:0,tk:0,J:0,a1:0,a2:0,s1:0,s2:0,g3:0,zb:0,j0:0,j1:0,j2:0,n:0})});

function mix(){var o={};for(var i=0;i<arguments.length;i++)for(var k in arguments[i])o[k]=arguments[i][k];return o}
function N(v){return Math.round(v*100)/100}
function clamp(v,a,b){return v<a?a:v>b?b:v}
function P(p){return 'M'+p.map(function(q){return q[0].toFixed(1)+' '+q[1].toFixed(1)}).join('L')+'Z'}
function pts(d){return d.replace(/^M|Z$/g,'').split('L').map(function(p){return p.split(' ').map(Number)})}
function set(e,a,v){var c=e._m||(e._m={});if(c[a]!==v){c[a]=v;if(v===null)e.removeAttribute(a);else e.setAttribute(a,v)}}
function T(e,s){set(e,'transform',s)}
var RAD=Math.PI/180;
function rot(x,y,a){var c=Math.cos(a*RAD),s=Math.sin(a*RAD);return [x*c-y*s,x*s+y*c]}

function zero(d){var N=30,o=[],n=[];for(var k=0;k<N;k++){var t=k/N*2*Math.PI,c=Math.cos(t),q=Math.sin(t),g=function(v,m){return (v<0?-1:1)*Math.pow(Math.abs(v),2/m)},w=Math.sin(k*2.7)*1.1,
 x=(80+w)*g(c,2.35),y=(106+w)*g(q,2.35),e=Math.exp(-Math.pow(y/40,2));o.push([x*(1-d*.32*e+d*.07*(1-e)),y]);
 x=(28+w*.6)*g(c,2.2);y=(58+w)*g(q,2.2);n.push([x*(1-d*.62*Math.exp(-Math.pow(y/34,2))),y])}return P(o)+P(n.reverse())}

/* ---------- one clock for the whole page. It stops when nothing moves. */
var raf=0,last=0,mods=[],sy=0,vh=1,vw=1,paused=false,frames=0;
function calm(){return still.matches}
function wake(){if(!raf&&!still.matches&&!document.hidden)raf=requestAnimationFrame(frame)}
function frame(t){raf=0;var dt=last?clamp((t-last)/1000,.001,.05):.016;last=t;frames++;var go=false;
 mods.forEach(function(m){if(m.b>sy-60&&m.t<sy+vh+60&&m.step(dt))go=true});
 if(go)wake();else last=0}
/* a spring: x follows t. k is stiffness, c is drag */
function spr(k,c,x){return {x:x||0,v:0,t:x||0,k:k,c:c}}
function sstep(s,dt){if(s.x===s.t&&!s.v)return false;var n=Math.ceil(dt/.009),h=dt/n;for(;n--;){s.v+=((s.t-s.x)*s.k-s.v*s.c)*h;s.x+=s.v*h}
 if(Math.abs(s.v)<.02*s.k/60+.004&&Math.abs(s.x-s.t)<.004+Math.abs(s.t)*.0005){s.x=s.t;s.v=0}return true}
/* cues on a set of numbers: {at,dur,to,e} moves, {at,dur,arc,h} hops, {at,f} happens */
function Line(o){this.o=o;this.q=[];this.r=[];this.t=0;this.end=null}
Line.prototype={play:function(q,end){this.q=q.slice().sort(function(a,b){return a.at-b.at});this.r=[];this.t=0;this.end=end||null},
 stop:function(){this.q=[];this.r=[];this.end=null},busy:function(){return this.q.length+this.r.length>0},
 step:function(dt){if(!this.busy())return false;this.t+=dt*1000;var o=this.o(),t=this.t,me=this;
  while(this.q.length&&this.q[0].at<=t){(function(c){if(c.f){c.f();return}c=mix(c);
    if(c.to){c.from={};c.to=mix(c.to);for(var k in c.to){c.from[k]=o[k];me.r.forEach(function(r){if(r.to)delete r.to[k]})}}
    me.r.push(c)})(this.q.shift());o=this.o()}
  this.r=this.r.filter(function(c){var p=Math.min(1,(t-c.at)/c.dur);
   if(c.arc)o[c.arc]=p<1?-c.h*4*p*(1-p):0;else for(var k in c.to)o[k]=p<1?c.from[k]+(c.to[k]-c.from[k])*(c.e||io)(p):c.to[k];return p<1});
  if(!this.busy()&&this.end){var f=this.end;this.end=null;f()}return true}};
function c(at,dur,to,e){return {at:at,dur:dur,to:to,e:e}}
function on(at,f){return {at:at,f:f}}
function hop(at,dur,k,h){return {at:at,dur:dur,arc:k,h:h}}
function io(t){return t<.5?4*t*t*t:1-Math.pow(-2*t+2,3)/2}
function sine(t){return .5-.5*Math.cos(Math.PI*t)}
function out(t){return 1-Math.pow(1-t,3)}
function heavy(t){return t*t}
function punch(t){return t*t*t*.55+t*t*.45}
function back(t){var c=1.4;return 1+(c+1)*Math.pow(t-1,3)+c*Math.pow(t-1,2)}
function firm(t){var c=.8;return 1+(c+1)*Math.pow(t-1,3)+c*Math.pow(t-1,2)}
function roll(t){return t<.45?t*1.15:1-Math.pow((1-t)/.55,1.3)*.4825}
function land(t){var c=.45;return 1+(c+1)*Math.pow(t-1,3)+c*Math.pow(t-1,2)}
function more(t){var c=2.5;return 1+(c+1)*Math.pow(t-1,3)+c*Math.pow(t-1,2)}
function rnd(a,b){return a+Math.random()*(b-a)}

/* ---------- eyes, for every size of crab */
function eye(g){var r=+g.querySelector('.pupil').getAttribute('data-r'),w=pts(g.querySelector('.bal .wh').getAttribute('d')),cx=0,cy=0,l=all('.lid path',g),p=pts(l[0].getAttribute('d')),d0=l[0].getAttribute('d'),pu=g.querySelector('.pupil');
 w.forEach(function(q){cx+=q[0]/w.length;cy+=q[1]/w.length});var n=p.length-1;
 return function(shut,tilt,px,py){T(pu,'translate('+N(px*r)+' '+N(py*r)+')');var d=d0;
  if(Math.abs(shut)>.004||Math.abs(tilt)>.004)d=P(p.map(function(q,i){if(i&&i<n)return q;var inner=Math.abs(q[0]+0)<Math.abs(cx)?1:-1,lo=cy+r*(inner>0?1:.94),y=shut>0?q[1]+(lo-q[1])*Math.min(shut,1.08):q[1]+shut*r*.62;
   return [cx+(q[0]-cx)*(1-.3*Math.max(0,shut)),y+tilt*inner*r*.34]}));
  l.forEach(function(e){set(e,'d',d)})}}

/* ---------- legs: hip, knee, ankle, tip. A foot stays where it stands until the body has left it behind */
function Legs(root,o){this.o=o;this.l=all('.lg',root).map(function(g){var j=g.getAttribute('data-j').split(' ').map(Number),e=g.children,L={H:[j[0],j[1]],K:[j[2],j[3]],A:[j[4],j[5]],T:[j[6],j[7]],tip:e[0],shin:e[1],thigh:e[2],f:0,s:null};
  L.l1=Math.hypot(L.K[0]-L.H[0],L.K[1]-L.H[1]);L.l2=Math.hypot(L.T[0]-L.K[0],L.T[1]-L.K[1]);
  L.a1=Math.atan2(L.K[1]-L.H[1],L.K[0]-L.H[0]);L.a2=Math.atan2(L.T[1]-L.K[1],L.T[0]-L.K[0]);
  var p=Math.atan2(L.T[1]-L.H[1],L.T[0]-L.H[0]),d=L.a1-p;while(d>Math.PI)d-=2*Math.PI;while(d<-Math.PI)d+=2*Math.PI;L.sg=d<0?-1:1;return L});this.n=0;this.want=0}
Legs.prototype={lift:function(i,x){var l=this.l[i];if(!l.s)l.s={t:0,a:l.f,b:x,d:this.o.dur}},
 march:function(){var i=[6,5,4,7,2,1,0,3][this.n++%8];this.lift(i,this.l[i].f)},
 home:function(x){this.l.forEach(function(l){l.f=x||0;l.s=null})},
 step:function(dt,x,v){var o=this.o,L=this.l,any=false,me=this;
  L.forEach(function(l,i){var e=x+clamp(v*o.dur*.9,-o.str,o.str)-l.f;
   if(!l.s&&Math.abs(e)>(Math.abs(v)<12*o.k?1.2*o.k:o.str)){var a=L[i-2],b=L[i+2],m=L[i^1];if(!(a&&a.s)&&!(b&&b.s)&&!(m&&m.s))me.lift(i,l.f+e)}
   if(l.s){any=true;l.s.t+=dt/l.s.d;if(l.s.t>=1){l.f=l.s.b;l.s=null;if(o.plant)o.plant(l,i)}else l.f=l.s.a+(l.s.b-l.s.a)*sine(l.s.t)}});
  return any},
 pose:function(hip){var o=this.o;this.l.forEach(function(l){var H=hip(l.H),u=l.s?Math.sin(Math.PI*l.s.t):0,tx=l.T[0]+l.f,ty=l.T[1]-u*o.up,dx=tx-H[0],dy=ty-H[1];
   if(!u&&Math.abs(l.f)<.05&&Math.abs(H[0]-l.H[0])<.05&&Math.abs(H[1]-l.H[1])<.05){T(l.thigh,'');T(l.shin,'');T(l.tip,'');return}
   var d=clamp(Math.hypot(dx,dy),Math.abs(l.l1-l.l2)+2,l.l1+l.l2-1),a=Math.acos(clamp((l.l1*l.l1+d*d-l.l2*l.l2)/(2*l.l1*d),-1,1)),q=Math.atan2(dy,dx)+l.sg*a,kx=H[0]+l.l1*Math.cos(q),ky=H[1]+l.l1*Math.sin(q),r=Math.atan2(ty-ky,tx-kx);
   T(l.thigh,'translate('+N(H[0])+' '+N(H[1])+') rotate('+N((q-l.a1)/RAD)+') translate('+-l.H[0]+' '+-l.H[1]+')');
   var s='translate('+N(kx)+' '+N(ky)+') rotate('+N((r-l.a2)/RAD)+') translate('+-l.K[0]+' '+-l.K[1]+')';
   T(l.shin,s);T(l.tip,s+(u?' rotate('+N(-l.sg*u*17)+' '+l.A[0]+' '+l.A[1]+')':''))})}};

/* ---------- small crabs: the three under the slab, and the ones further down the page */
function Small(g){var p=g.firstElementChild,d=p.getAttribute('d').split('M').slice(1).map(pts),body=document.createElementNS('http://www.w3.org/2000/svg','g');
 while(p.nextSibling)body.appendChild(p.nextSibling);g.appendChild(body);
 return function(ph,amp){set(p,'d',d.map(function(s,i){var a=ph+i*2.2;return 'M'+s.map(function(q,n){return n<2?q.join(' '):N(q[0]+Math.sin(a)*7*amp)+' '+N(q[1]-Math.max(0,Math.cos(a))*11*amp)}).join('L')}).join(''));
  T(body,amp?'translate(0 '+N(-Math.abs(Math.sin(ph))*3.4*amp)+') rotate('+N(Math.sin(ph)*2.2*amp)+')':'')}}

/* ================= the big crab */
var C,S,now=0,el={},hero=$('top'),crab=document.querySelector('.crab');
['armL','clawL','fL','armR','clawR','clawF','fR','three','zero','g1','decoy','g3','slab','b0','b1','b2','under'].forEach(function(i){el[i]=$(i)});
var zp=all('#zero .z'),zsh=zp[0],tsh=el.three.firstElementChild,msgs=all('.msg'),small=['b0','b1','b2'].map(function(i){return Small(el[i])});
/* a limb between two points: colour, key line, and a toothed shadow along the underside */
function limb(a,b,wa,wb,n){var dx=b[0]-a[0],dy=b[1]-a[1],l=Math.sqrt(dx*dx+dy*dy)||1,nx=-dy/l,ny=dx/l,s=dx>0?1:-1,L=[],R=[],f=[0,.1,.5,.9,1],m=[.6,1,1.05,1,.6];
 f.forEach(function(t,i){var w=(wa+(wb-wa)*t)/2*m[i],x=a[0]+dx*t,y=a[1]+dy*t;L.push([x+nx*w,y+ny*w]);R.push([x-nx*w,y-ny*w])});
 var sh=[];n=n||Math.max(6,Math.round(l/9));
 for(var i=0;i<=n;i++){var t=.08+.84*i/n,w=(wa+(wb-wa)*t)/2;sh.push([a[0]+dx*t+nx*w*s,a[1]+dy*t+ny*w*s])}
 for(i=n;i>=0;i--){t=.08+.84*i/n;w=(wa+(wb-wa)*t)/2*(i%2?.45+.14*Math.sin(i*5):.86);sh.push([a[0]+dx*t+nx*w*s,a[1]+dy*t+ny*w*s])}
 return [P(L.concat(R.reverse())),P(sh)]}
var arm={};['armL','armR'].forEach(function(i){var h='<path class="or" transform="translate(6 5)"/><path class="kl"/><path class="bk"/>';el[i].innerHTML=h+h;arm[i]=[].slice.call(el[i].children)});
function reach(i,a,b,d){var w=C.aw,q=limb(a,b,w,w*1.05,calm()?0:Math.round(12*C.k+5)).concat(limb(b,d,w,w*.95,calm()?0:Math.round(7*C.k+5))),e=arm[i];
 for(var n=0;n<2;n++){set(e[n*3],'d',q[n*2]);set(e[n*3+1],'d',q[n*2]);set(e[n*3+2],'d',q[n*2+1])}}
/* the two compositions, taken apart */
function body(cls){var r=crab.querySelector('g.'+cls),b=r.querySelector('.shl').parentNode;
 return {eyes:b.querySelector('.eyes'),eye:all('.eye',b).map(eye),shl:b.querySelector('.shl'),mo:b.querySelector('.mo'),cut:b.querySelector('.cut'),lgs:b.querySelector('.lgs'),
  sa:all('#g1 g.'+cls+' .sa')[0],sb:all('#g1 g.'+cls+' .sb')[0],
  plates:all('.lgs g[transform],.shl>g[transform]',b).concat(all('#palm>g[transform],#fing>g[transform]')).map(function(e){var m=e.getAttribute('transform').match(/[\d.]+/g);return [e,+m[0],+m[1]]})}}
D.b=body('d');U.b=body('p');
[D,U].forEach(function(o){o.legs=new Legs(o.b.lgs,{k:o.k,str:58*o.k,up:52*o.k,dur:.15,plant:function(){A.by.v+=26*o.k;A.ey.v+=30*o.k}})});

/* loose parts: b body, e eye stalks, l left claw, r right claw, f fingers, t swing of the 3, m ink plates, z the zero */
var A={bx:spr(90,11),by:spr(170,13),br:spr(80,9),ex:spr(150,9),ey:spr(210,11),lx:spr(120,12),ly:spr(110,11),la:spr(110,10),lf:spr(380,22),rx:spr(100,11),ry:spr(95,10),ra:spr(90,9),rf:spr(320,20),tr:spr(62,4.6),
 mx:spr(300,13),my:spr(260,12),zx:spr(210,13),zy:spr(210,13),zq:spr(460,15),zw:spr(120,6),sr:spr(240,10),q:spr(260,14),gx:spr(190,24),gy:spr(190,24),gw:spr(60,15),bl:spr(200,26)};
var Io={by:0,bx:0,br:0,ly:0,la:0,lf:0,ry:0,ra:0,rf:0,q:0,gx:0,gy:0,bl:0,bl2:0},Ii=mix(Io),Pt={lf:0,q:0,lx:0,ly:0,zx:0,zy:0,bx:0,br:0,bl:0,gx:0,gy:0,w:0};
var act=new Line(function(){return S}),idl=new Line(function(){return Ii});
function hit(p){var k=C.k;A.mx.v+=150*p*k;A.my.v-=95*p*k;A.by.v+=190*p*k;A.ey.v+=150*p*k;A.tr.v+=rnd(20,40)*p}

function fixed(){C.baby.forEach(function(b,i){el['b'+i].style.display=''});el.under.setAttribute('x',C.under[0]);el.under.setAttribute('y',C.under[1]);el.under.setAttribute('font-size',C.under[2])}
function draw(){
 var k=C.k,B=C.b,X=S.X+A.bx.x,Y=S.Yb+A.by.x,R=S.Rb+A.br.x,V=S.V,mx=A.mx.x,my=A.my.x;
 function hip(p){var q=rot(p[0],p[1]-C.py,R);return [q[0]+X,q[1]+C.py+Y]}
 var bt=X||Y||R?'translate('+N(X)+' '+N(Y)+') rotate('+N(R)+' 0 '+C.py+')':'';
 T(B.shl,bt);T(B.mo,bt);T(B.eyes,'translate('+N(X+A.ex.x)+' '+N(Y+A.ey.x+S.tk*C.tuck)+') rotate('+N(R+A.ex.x*.1)+' 0 '+C.py+')');
 T(B.cut,'translate('+N(clamp(X*.8+mx,-6*k,6*k))+' '+N(clamp(Y*.6+my,-5*k,5*k))+')');
 var bl=S.Bo+Ii.bl+A.bl.x,w=A.gw.x,gx=clamp(S.Px*(1-w)+A.gx.x*w+Ii.gx,-.5,.5),gy=clamp(S.Py*(1-w)+A.gy.x*w+Ii.gy,-.42,.5);
 B.eye.forEach(function(f,i){f(clamp(bl+(i?Ii.bl2:0),-.5,1.05),S.Bt,gx,gy)});
 C.legs.pose(hip);
 if(mx!==B.mx||my!==B.my){B.mx=mx;B.my=my;B.plates.concat(arm.armL[0]&&[[arm.armL[0],6,5],[arm.armL[3],6,5],[arm.armR[0],6,5],[arm.armR[3],6,5]]).forEach(function(p){T(p[0],'translate('+N(p[1]+mx*p[1]/6)+' '+N(p[2]+my*p[1]/6)+')')})}
 /* left arm, and the zero while the claw has it */
 var W=[S.Fx+S.X+.55*A.bx.x+A.lx.x,S.Fy+S.Yb+.55*A.by.x+A.ly.x],a=S.Fa+A.la.x+.6*R;
 reach('armL',hip(C.S),[S.Gx+S.X+.75*A.bx.x+.5*A.lx.x,S.Gy+S.Yb+.75*A.by.x+.5*A.ly.x],W);
 T(el.clawL,'translate('+N(W[0])+' '+N(W[1])+') rotate('+N(a)+') scale('+k+')');T(el.fL,'rotate('+N(S.L+A.lf.x)+')');
 var z=C.idle,h=S.H,o=rot(z.Zx-z.Fx,z.Zy-z.Fy,a+2),zx=S.Zx+(W[0]+o[0]-S.Zx)*h,zy=S.Zy+(W[1]+o[1]-S.Zy)*h,zr=S.Zr+(z.Zr+a+2-S.Zr)*h,zs=S.Zs+(z.Zs-S.Zs)*h,g=1-h,sq=A.zq.x*g,wb=A.zw.x*g,H2=106*zs,u=rot(0,-H2,wb);
 C.z=[zx,zy,zr,zs];
 T(el.zero,'translate('+N(zx+u[0]+A.zx.x*h)+' '+N(zy+H2+u[1]+H2*sq+S.zb+A.zy.x*h)+') rotate('+N(zr+wb)+') scale('+N(zs*(1+.3*sq))+' '+N(zs*(1-sq))+')');
 var sh=rot(9,8,-(zr-clamp(zr,-12,12)));T(zsh,'translate('+N(sh[0]+mx*1.4)+' '+N(sh[1]+my*1.4)+')');
 var q=Math.round((S.Q+A.q.x)*50)/50;if(q!==C.lq){C.lq=q;var d=zero(q);zp.forEach(function(p){set(p,'d',d)})}
 /* right arm and the three */
 var rx=(S.X+.55*A.bx.x+A.rx.x)*V+S.X*(1-V),ry=(S.Yb+.55*A.by.x+A.ry.x)*V,ra=(A.ra.x+.6*R)*V;W=[S.Wx+rx,S.Wy+ry];
 reach('armR',hip(C.SR),[S.Ex+S.X+(.75*A.bx.x+.5*A.rx.x)*V,S.Ey+S.Yb+(.75*A.by.x+.5*A.ry.x)*V],W);
 var cw='translate('+N(W[0])+' '+N(W[1])+') rotate('+N(S.A+ra)+') scale('+(-k)+' '+k+')';T(el.clawR,cw);T(el.clawF,cw);T(el.fR,'rotate('+N(S.O-A.rf.x*V)+')');
 if(S.J){var f=clamp((S.Ts-C.idle.Ts)/(C.hold.Ts-C.idle.Ts),0,1.2),g=C.grip,l=g[0]+(g[2]-g[0])*f,b=(g[1]+(g[3]-g[1])*f+S.A)*RAD;S.Tx=S.Wx+l*Math.cos(b);S.Ty=S.Wy+l*Math.sin(b)}
 var K=S.K,tw=A.tr.x*V*K;o=rot(S.Tx-S.Wx,S.Ty-S.Wy,ra);var tx=S.Tx+(S.Wx+rx+o[0]-S.Tx)*K,ty=S.Ty+(S.Wy+ry+o[1]-S.Ty)*K,g0=rot(-95*S.Ts,95*S.Ts,S.Tr),g1=rot(g0[0],g0[1],tw);
 T(el.three,'translate('+N(tx+g0[0]-g1[0])+' '+N(ty+g0[1]-g1[1])+') rotate('+N(S.Tr+ra*K+tw)+') scale('+N(S.Ts)+')');
 sh=rot(12,10,-(S.Tr-clamp(S.Tr,-12,12)));T(tsh,'translate('+N(sh[0]+mx*1.4)+' '+N(sh[1]+my*1.4)+')');
 /* props */
 set(el.g1,'opacity',S.G1>.5?1:0);set(el.g3,'opacity',S.G3>.5?1:0);
 T(B.sa,'translate('+N(S.a1)+' '+N(S.s1)+')');T(B.sb,'translate('+N(S.a2)+' '+N(S.s2)+')');
 T(el.decoy,'translate('+N(S.Cx)+' '+N(S.Cy)+') rotate('+N(S.Cr)+') scale('+C.decoy+')');
 T(el.g3,'translate('+N(S.g3)+' 0)');T(el.slab,'translate('+C.slab[0]+' '+C.slab[1]+') rotate('+N(Math.min(0,S.R+A.sr.x))+') scale('+C.slab[2]+')');
 set(el.under,'opacity',S.R<-6?1:0);
 C.baby.forEach(function(b,i){T(el['b'+i],'translate('+b[0]+' '+N(b[1]+S['j'+i])+') scale('+b[2]+')')});
 msgs.forEach(function(m){set(m,'opacity',S.M>.35&&+m.getAttribute('data-m')===S.n?1:0)})}

/* ---------- performances. Each returns cues that start from wherever the crab is now */
function end(n){var i=C.idle,u=mix(i,C.up,{K:0,V:0});
 return !n?mix(i):n===1?mix(u,C.aim,C.push,C.drop,{H:0}):n===3?mix(u,C.grab,C.lift,C.drop,{H:0}):mix(i,C.hold,{Q:1.05,V:0,n:n})}
function pick(o,ks){var r={};ks.split(' ').forEach(function(k){r[k]=o[k]});return r}
var RK='Ex Ey Wx Wy A O',TK='Tx Ty Ts Tr';
/* the right claw goes between high and low round the outside, so nothing passes in front of the words */
function swing(q,t,d,to,held){var x=to.Wx,low=held&&to.Wy<C.hold.Wy,s=low?.3:0,g=held&&!low?.58:.5;
 q.push(c(t,d*(low?.34:.44),{Wx:C.out+(low?300:0)},out),c(t+d*g,d*(1-g),{Wx:x},firm),c(t+d*s,d*((g>.5?.7:.86)-s),{Wy:to.Wy},io),c(t+d*(.12+s*.6),d*(.74-s*.6),{A:to.A},io),c(t,d,{Ex:to.Ex,Ey:to.Ey,O:to.O},io));
 if(held)q.push(c(t,1,{J:1}),c(t+d*.3,d*.62,{Ts:held.Ts,Tr:held.Tr},io),c(t+d+4,1,mix(held,{J:0})))}
/* the claw lets go; the zero hangs a moment, then has weight */
function letgo(q,t){var k=C.k,d=C.drop,z=C.idle;
 q.push(c(t-330,140,{Px:-.4,Py:-.3,Bo:-.25}),c(t-150,140,{L:-5,Q:1.2},sine),c(t-150,150,{Fa:z.Fa+3},sine),c(t,170,{L:38,Q:.05},more),c(t,190,{Fa:z.Fa-(mq.matches?17:9)},out),
  on(t+70,function(){S.Zx=C.z[0];S.Zy=C.z[1];S.Zr=C.z[2];S.Zs=C.z[3];S.H=0;A.lx.v-=60*k;A.ly.v-=170*k}),
  c(t+95,90,{Zy:z.Zy-7*k,Zr:z.Zr-9},out),c(t+70,215,{Zx:C.side},sine),
  c(t+185,340,{Zy:d.Zy},heavy),c(t+185,340,{Zs:d.Zs},sine),c(t+185,340,{Zr:-23},heavy),c(t+190,300,{Px:-.46,Py:.45}),c(t+300,260,{Fa:z.Fa},back),
  on(t+525,function(){S.Zr-=180;A.zq.v+=7.4;hit(1);A.sr.v+=30;C.legs.march();C.legs.march()}),
  hop(t+555,170,'zb',19*k),hop(t+735,190,'zb',mq.matches?2:-13),c(t+555,375,{Zx:d.Zx,Zr:d.Zr},roll),on(t+728,function(){A.zq.v+=2.4}),on(t+915,function(){A.zw.v+=64;A.mx.v+=50*k}),
  hop(t+535,190,'s1',11*k),hop(t+560,190,'s2',13*k),
  c(t+900,220,{Px:d.Px,Py:d.Py,Bo:0}));
 return t+1000}
/* down, round the outside, snap, and up again with the load */
function regrab(q){var k=C.k,z=C.idle,d=C.drop,gone=S.Zy>z.Zy+70*k;
 if(!gone){q.push(c(0,110,pick(z,'Zx Zy Zr Zs'),out),c(30,80,{L:-6,Q:1.2},heavy),c(60,60,{H:1}),c(150,200,mix(pick(z,'Fx Fy Fa Gx Gy L Q')),back),on(110,function(){hit(.5)}));return 300}
 q.push(c(0,90,{Px:-.45,Py:.45}),c(0,100,{Zx:C.side,Zy:d.Zy,Zs:d.Zs},out),c(0,100,{Zr:d.Zr-180},out),c(0,1,{zb:0}),c(0,115,pick(C.pick,'Fx Gx Gy'),out),c(20,130,{Fy:C.pick.Fy,Fa:-216},sine),c(0,90,{L:34}),c(118,50,{L:-6,Q:1.15},heavy),
  on(160,function(){hit(.45)}),c(162,60,{H:1},sine),
  c(205,270,pick(z,'Fa Gx Gy'),land),c(205,230,{Fy:z.Fy},out),c(205,270,{Fx:z.Fx},io),c(380,220,{L:0,Q:z.Q},back),on(420,function(){A.ly.v+=230*k;A.la.v+=70;A.by.v+=120*k;A.q.v+=3}));
 return 440}
/* the 3 goes up and out of the way, or comes back down into the claw */
function toss(q,t){var i=C.idle,k=C.k,o=pick(i,RK);
 if(S.M>.1||S.Ts>i.Ts*1.2){swing(q,t,330,o,pick(i,TK));q.push(c(t+130,1,{M:0}),c(t+335,1,{K:1}));t+=340}
 q.push(c(t,120,{Wx:i.Wx,Wy:i.Wy+(mq.matches?4:30),A:i.A+9,Tx:i.Tx+4*k,Ty:i.Ty+(mq.matches?4:30),O:-17,V:1},out),
  c(t+120,130,{Wy:i.Wy-54*k,Ey:i.Ey-26*k,A:i.A-9,Ty:i.Ty-60*k,O:-13},heavy),c(t+205,90,{O:26},out),c(t+215,40,{K:0}),
  c(t+250,300,mix(C.up),function(p){return 1-(1-p)*(1-p)}),on(t+230,function(){A.by.v+=150*k;A.ey.v-=120*k}),c(t+250,120,{V:0}));return t+270}
function fetch3(q,t){var i=C.idle,k=C.k;swing(q,t,330,mix(pick(i,RK),{Wy:i.Wy-34*k,O:20}));q.push(c(t,1,{Ts:i.Ts,Tr:-30,Tx:i.Tx,M:0,K:0}),c(t+70,330,pick(i,TK),heavy),c(t+345,70,{O:-15},heavy),c(t+400,40,{K:1,V:1}),
  c(t+400,90,{Wy:i.Wy+(mq.matches?3:22),Ty:i.Ty+(mq.matches?3:22)},out),c(t+490,220,{Wy:i.Wy,Ty:i.Ty,O:i.O},back),on(t+400,function(){A.tr.v+=70;A.by.v+=130*k;A.mx.v+=70*k}));return t+470}
/* out it comes, right in front of you */
function thrust(q,t,n){var i=C.idle,h=C.hold,k=C.k;
 q.push(c(t,170,{Wx:i.Wx+14*k,Wy:i.Wy-44*k,A:i.A+15,Ex:i.Ex+12*k,Ty:i.Ty-46*k,Tx:i.Tx+44*k,Ts:i.Ts*.94,Tr:i.Tr+12,K:0},out),c(t+100,120,{V:0}),
  c(t+120,1,{n:n}),c(t+395,1,{M:1}),c(t+190,200,{Rb:1.1},sine),c(t+470,260,{Rb:0},back),
  c(t+260,200,pick(h,'Px Py')),on(t+500,function(){hit(.75);C.legs.march();C.legs.march()}));swing(q,t+172,430,h,pick(h,TK));return t+780}
function plan(n){S.J=0;var q=[],t=0,k=C.k,i=C.idle,up=S.K<.5&&S.Ty<C.up.Ty*.5,w=C.far;
 q.push(c(0,160,{X:0,Yb:0,Rb:0,Bo:0,Bt:0,tk:0}));
 if(S.G1>.5&&n!==1)q.push(c(0,150,{a2:w,a1:w},out),c(0,130,{Cx:i.Cx+w},out),c(155,1,{G1:0,a1:0,a2:0,Cx:i.Cx,Cy:i.Cy,Cr:0}));
 if(S.G3>.5&&n!==3)q.push(c(0,70,{R:0},heavy),on(68,function(){hit(.4)}),c(0,150,{g3:w},out),c(205,1,{G3:0,g3:0,R:0}));
 if(S.H<.95)t=regrab(q);else q.push(c(0,140,mix(pick(i,'Fx Fy Fa Gx Gy L Q'))));
 if(!n){if(up||S.K<.5&&S.M<.3)t=Math.max(t,fetch3(q,0));else{swing(q,0,400,i,pick(i,TK));q.push(c(130,1,{M:0}),c(406,1,{K:1,V:1}),on(400,function(){A.tr.v+=60;A.ry.v+=80*k}));t=Math.max(t,410)}}
 else if(n===2||n===4){
  if(up)t=Math.max(t-80,fetch3(q,0));
  else if(S.M>.3){q.push(c(0,240,{Wx:C.hold.Wx+520*k,Tx:C.hold.Tx+520*k,Wy:C.hold.Wy-40*k,Ty:C.hold.Ty-40*k,Tr:9},heavy),c(240,1,mix(pick(i,TK),{M:0,K:1})),c(241,1,mix(pick(i,RK))));t=Math.max(t,250)}
  if(n===2){/* it thinks about it. No. */
   q.push(c(t,150,{Px:-.45,Py:-.3,Bo:-.2}),c(t+110,150,{L:7,Q:.45},sine),c(t+300,70,{L:-7,Q:1.42},heavy),on(t+365,function(){hit(.6);A.la.v-=60}),c(t+380,220,{L:-3,Q:1.2},back),c(t+330,110,{Bo:.34,Bt:.7,Px:0,Py:0}),
    c(t+390,95,{X:-17*k},sine),c(t+485,105,{X:15*k},sine),c(t+590,105,{X:-11*k},sine),c(t+695,105,{X:6*k},sine),c(t+800,120,{X:0},sine));t=thrust(q,t+640,n)}
  else{/* it looks for the file: under itself on one side, then the other. Nothing. */
   q.push(c(t,190,{X:24*k,Yb:9*k,Rb:1.7,Px:.48,Py:.45,Bo:-.4},io),c(t+300,260,{X:-26*k,Rb:-1.9,Px:-.48,Py:.45},io),c(t+320,240,{Fx:i.Fx-14*k,Fy:i.Fy-22*k,Fa:-6},sine),c(t+650,220,{X:0,Yb:0,Rb:0,Px:0,Py:0,Bo:.3,Bt:.5},back),c(t+650,240,mix(pick(i,'Fx Fy Fa'),{L:-3,Q:1.3}),back),on(t+860,function(){hit(.35)}));t=thrust(q,t+700,n)}
  q.push(c(t-160,200,{Bo:0,Bt:0,Q:1.05,L:-3}));}
 else{
  if(!up){if(S.M>.1||S.Ts>i.Ts*1.2)t=Math.max(t,250);toss(q,t===250?0:t)}else if(S.Wy>i.Wy+60*k||S.A<-60)swing(q,0,320,mix(pick(i,RK),{Wy:i.Wy-34*k,O:12}));else q.push(c(0,170,mix(pick(i,RK),{Wy:i.Wy-34*k,O:12}),out));
  if(n===1){var p=C.push,a=C.aim,b=Math.round(t+30);
   if(S.G1<.5||S.a1>w*.4)q.push(c(b,1,{G1:1,a1:w,a2:w,Cx:i.Cx+w,Cy:i.Cy,Cr:0}));else q.push(c(b,1,{G1:1}));
   q.push(c(b+20,400,{a1:0},land),c(b+110,390,{a2:0},out),c(b+200,400,{Cx:i.Cx},out),c(b+20,230,{Cy:i.Cy,Cr:0}),on(b+470,function(){A.mx.v+=60*k}),
    c(b+240,160,{Px:-.42,Py:.45}),c(b+430,430,{Px:.36,Py:.45},sine),c(b+880,110,{Bo:.42,Bt:.6}),
    on(b+835,function(){if(S.A>120)S.A-=360}),c(b+855,155,{Wx:a.Wx+8*k,Wy:a.Wy-(mq.matches?26:44)*k,A:a.A-9},out),
    c(b+1020,190,{Wx:p.Wx,Wy:p.Wy,A:a.A,Ex:mix(a,p).Ex,Ey:mix(a,p).Ey},punch),c(b+1110,240,{Cx:p.Cx,Cy:p.Cy},out),c(b+1110,170,{Cr:p.Cr+13},out),c(b+1290,260,{Cr:p.Cr},back),
    on(b+1115,function(){hit(.7);A.bx.v-=60*k;C.legs.march()}),hop(b+1130,150,'s2',9*k),c(b+1240,140,{Bo:.1,Bt:0}));if(a.A<-120)q.push(c(b+400,400,mix(pick(a,'Ex Ey Wy O'),{A:a.A+360}),io),c(b+400,190,{Wx:a.Wx+210},out),c(b+590,230,{Wx:a.Wx},io));else swing(q,b+390,420,a);t=letgo(q,b+1590)}
  else{var g=C.grab,l=C.lift,e=Math.round(t+30);
   if(S.G3<.5)q.push(c(e,1,{G3:1,g3:w,R:0}));
   q.push(c(e+20,430,{g3:0},land),c(e+250,200,{Px:.3,Py:.45}),on(e+430,function(){A.sr.v-=20;A.mx.v+=60*k}),
    c(e+720,110,{R:-4,Wy:g.Wy-12*k,Bo:.45,Bt:.7,Rb:-.5},out),c(e+850,90,{R:0,Wy:g.Wy+4*k,Rb:.3},heavy),on(e+930,function(){hit(.5)}),
    c(e+1020,120,{Wy:g.Wy+12*k,Yb:9*k,O:-20},out),c(e+1140,420,mix(pick(mix(g,l),RK),{R:l.R}),back),c(e+1140,300,{Yb:-6*k,Rb:-1.5},out),c(e+1460,260,{Yb:0,Rb:0},back),
    c(e+1230,130,{Bo:-.45,Bt:0}),hop(e+1290,240,'j1',30*k),hop(e+1370,230,'j0',24*k),hop(e+1450,260,'j2',34*k),hop(e+1640,180,'j1',12*k),hop(e+1720,190,'j0',14*k));
   swing(q,e+290,420,g);t=letgo(q,e+1830);q.push(hop(t-390,200,'j0',20*k),hop(t-375,220,'j2',26*k),hop(t-360,210,'j1',23*k))}}
 q.push(c(t,240,end(n)));return q}
function perform(n){idl.stop();clearTimeout(idleT);for(var x in Ii)Ii[x]=0;
 if(calm()){act.stop();S=end(n);loose();draw();return}
 act.play(plan(n),function(){S=end(now);idle(700)});wake()}
function loose(){for(var x in A){A[x].x=A[x].v=A[x].t=0}C.legs.home()}
/* it comes in sideways because the zero is falling */
function enter(){var k=C.k,i=C.idle;loose();S=mix(i,{X:C.come,Yb:9*k,tk:1,H:0,Zy:i.Zy-350*k,Zr:19,Q:0,L:36,Fa:4,Fy:i.Fy+24*k,Gy:i.Gy-96*k,Px:-.42,Py:-.4,Bo:-.45});C.legs.home(S.X);
 act.play([c(40,540,{X:-22*k},function(p){return p<.2?p*p*2.2:.088+(1-Math.pow(1-(p-.2)/.8,1.7))*.912}),c(40,170,{Yb:-7*k},out),c(300,260,{Yb:0},sine),c(330,230,{tk:0},more),c(120,440,{Zy:i.Zy},heavy),c(120,440,{Zr:i.Zr},sine),c(430,130,{Fy:i.Fy-16*k,Fa:-2,Gy:i.Gy},out),
  c(525,60,{L:-8,Q:1.35},heavy),c(560,60,{H:1}),on(575,function(){hit(1.15);A.la.v-=95;A.ly.v+=250*k;A.tr.v+=60}),c(600,170,{Fy:i.Fy},back),c(690,260,{L:0,Q:i.Q},back),c(560,240,{X:0},back),
  c(720,190,{Px:0,Py:0}),c(800,90,{Bo:1},sine),c(910,130,{Bo:0},sine),c(1050,60,mix(i))],function(){S=end(now);idle(260)});draw();wake()}

/* ---------- idle: uneven, and really still in between */
var idleT=0,prev=-1;
function may(){return !calm()&&!paused&&!document.hidden&&hm.b>scrollY&&!act.busy()}
function idle(ms){clearTimeout(idleT);if(may())idleT=setTimeout(gest,ms||rnd(260,1250))}
function gest(){if(!may()||Tug)return idle();var k=C.k,b=rnd(1500,2100),s=Math.random()<.5?-1:1,L=C.legs,n,q=[
  c(0,b*.45,{by:-6.5*k},sine),c(b*.45,b*.55,{by:0},sine),c(110,b*.45,{ly:-9*k,ry:-8*k,la:-1.1,ra:1.3},sine),c(110+b*.45,b*.55,{ly:0,ry:0,la:0,ra:0},sine)];
 function blink(t){q.push(c(t,70,{bl:1},heavy),c(t+95,120,{bl:0},out))}
 do n=Math.floor(Math.random()*(now?4:6));while(n===prev);prev=n;
 if(n===0){blink(rnd(200,800));if(s>0)blink(1100)}
 else if(n===1){/* tests its grip */ q.push(c(120,150,{gx:-.45,gy:-.3,bl:-.2}),c(380,90,{lf:now%2?-13:-6,q:.26},heavy),c(480,170,{lf:3,q:-.1},out),c(700,80,{lf:now%2?-15:-7,q:.34},heavy),on(770,function(){A.la.v-=26;A.mx.v+=26*k}),c(860,240,{lf:0,q:0},back),c(1150,170,{gx:0,gy:0,bl:0}));blink(1180)}
 else if(n===2){/* weight from one side to the other */ q.push(c(80,420,{bx:s*13*k,br:s*.75},sine),on(380,function(){L.lift(s>0?6:7,0)}),on(560,function(){L.lift(s>0?4:5,0)}),c(980,480,{bx:0,br:0},sine),on(1300,function(){L.lift(s>0?7:6,0)}));if(s>0)blink(620)}
 else if(n===3){/* looks round, one lid up */ q.push(c(60,120,{gx:s*.46,gy:.06}),c(260,140,{bl2:-.38}),c(860,150,{gx:-s*.4,bl2:0}),c(1350,150,{gx:0,gy:0}));blink(820)}
 else if(n===4){/* turns the 3 over in its fingers */ q.push(c(80,130,{gx:.46,gy:-.3}),c(200,260,{ra:7},sine),c(300,110,{rf:-11},out),c(430,80,{rf:3},heavy),on(500,function(){A.tr.v-=80}),c(560,300,{ra:-3.5},io),c(860,120,{rf:0}),c(980,380,{ra:0},back),c(1050,160,{gx:0,gy:0}));blink(1000)}
 else{/* snaps */ q.push(c(100,170,{rf:-17,ra:-3},out),c(330,60,{rf:4,ra:2},heavy),on(385,function(){A.tr.v+=75;A.mx.v-=40*k}),c(420,240,{rf:0,ra:0},back),c(640,150,{gx:.3}),c(1000,150,{gx:0}));blink(300)}
 idl.play(q,function(){idle()});wake()}

/* ---------- pointer: eyes at once, stalks next, shell last */
var Tug=null,lookT=0;
function look(x,y,hold){var r=crab.getBoundingClientRect(),u=r.width/1440,ex=r.left+r.width/2,ey=r.top+(mq.matches?164:70)*u,dx=x-ex,dy=y-ey,d=Math.hypot(dx,dy)||1,m=Math.min(1,d/(170*u+40));
 Pt.gx=dx/d*.47*m;Pt.gy=dy/d*.45*m;Pt.w=1;Pt.lean=clamp(dx/(vw*.5),-1,1);clearTimeout(lookT);lookT=setTimeout(function(){if(!Tug){Pt.w=0;Pt.lean=0;wake()}},hold||2600);wake()}
addEventListener('pointermove',function(e){if(calm())return;
 if(Tug&&e.pointerId===Tug.id){var u=crab.getBoundingClientRect().width/1440,dx=(e.clientX-Tug.x)/u,dy=(e.clientY-Tug.y)/u,d=Math.hypot(dx,dy)||1,m=62*C.k*(1-Math.exp(-d/(130*C.k)));Tug.m=Math.max(Tug.m,m/C.k);
  Pt.lx=dx/d*m*.7;Pt.ly=dy/d*m*.7;Pt.zx=dx/d*m*.34;Pt.zy=dy/d*m*.34;Pt.q=m/C.k/62*.55;Pt.bx=dx/d*m*.24;Pt.br=dx/d*m/C.k/62*-1.1;Pt.bl=.3;look(e.clientX,e.clientY);return}
 if(e.pointerType==='mouse'&&!paused&&hm.b>scrollY)look(e.clientX,e.clientY)},{passive:true});
hero.addEventListener('pointerdown',function(e){if(e.pointerType!=='mouse'&&!paused&&!calm())look(e.clientX,e.clientY,1100)},{passive:true});
var take=$('take');
take.addEventListener('pointerenter',function(e){if(e.pointerType==='mouse'&&!paused){Pt.lf=-5;Pt.q=.2;Pt.bl=.28;Pt.lx=-7*C.k;Pt.ly=-9*C.k;wake()}});
function off(){Pt.lf=Pt.q=Pt.bl=Pt.lx=Pt.ly=Pt.zx=Pt.zy=Pt.bx=Pt.br=0;wake()}
take.addEventListener('pointerleave',function(){if(!Tug)off()});
take.addEventListener('pointerdown',function(e){if(calm()||e.button)return;Tug={id:e.pointerId,x:e.clientX,y:e.clientY,m:0};try{take.setPointerCapture(e.pointerId)}catch(x){}
 Pt.lf=-7;Pt.q=.3;Pt.bl=.3;A.ly.v-=170*C.k;A.la.v+=40;A.zq.v+=1;A.ey.v-=70*C.k;wake()});
function drop(e){if(!Tug||e.pointerId!==Tug.id)return;var m=Tug.m;Tug=null;off();if(m>14){hit(m/62*.9);C.legs.march();C.legs.march()}}
take.addEventListener('pointerup',drop);take.addEventListener('pointercancel',drop);
/* pull at the zero, if you must */
var no=['It lets go when the list is complete.','Pick one of the four below.'],pulls=0;
take.addEventListener('click',function(){var i=pulls++%3,k=C.k;ask.textContent=no[i%2];if(calm()||act.busy())return;
 idl.stop();for(var x in Ii)Ii[x]=0;
 if(i===0)idl.play([c(0,60,{lf:-8,q:.5,ly:-20*k},out),c(60,60,{la:-7}),c(120,90,{la:6}),c(210,90,{la:-4,bl:.3}),c(300,260,{la:0,ly:0,lf:0,q:0,bl:0},back)],idle);
 else if(i===1)idl.play([c(0,60,{lf:-6,q:.35,bl:.35},out),c(40,90,{bx:-24*k},sine),c(130,110,{bx:24*k},sine),c(240,110,{bx:-18*k},sine),c(350,130,{bx:0},sine),c(480,220,{lf:0,q:0,bl:0},back)],idle);
 else idl.play([c(0,130,{la:-13,ly:-26*k,lf:-8,q:.6,bx:-16*k,br:-1.3,gx:-.45,gy:-.2},out),c(430,80,{lf:4,q:.1},out),on(560,function(){hit(.5)}),c(510,60,{lf:-9,q:.6},heavy),c(620,330,{la:0,ly:0,lf:0,q:0,bx:0,br:0,gx:0,gy:0},back)],idle);
 wake()});

var hm={t:0,b:1e4,el:hero,step:function(dt){var a=act.step(dt);if(a){var v=(S.X-(hm.x===undefined?S.X:hm.x))/dt,d=v-(hm.v||0);hm.v=v;A.ex.v-=clamp(d,-900,900)*.32;A.tr.v-=clamp(d,-900,900)*.05/C.k*.8}else hm.v=0;hm.x=S.X;
  if(idl.step(dt))a=true;
  var I=Ii,p=Pt,s=paused||now&&act.busy()?0:1,w=Tug?1:act.busy()?0:p.w*s;
  A.bx.t=I.bx+p.bx+(p.lean||0)*7*C.k*w;A.br.t=I.br+p.br+(p.lean||0)*.45*w;A.by.t=I.by;A.ex.t=(p.lean||0)*7*C.k*w;A.lx.t=p.lx;A.ly.t=I.ly+p.ly;A.la.t=I.la;A.lf.t=I.lf+p.lf;A.ry.t=I.ry;A.ra.t=I.ra;A.rf.t=I.rf;A.q.t=I.q+p.q;A.zx.t=p.zx;A.zy.t=p.zy;A.bl.t=p.bl;
  A.gx.t=p.gx;A.gy.t=p.gy;A.gw.t=w;
  for(var x in A)if(sstep(A[x],dt))a=true;
  if(C.legs.step(dt,S.X,hm.v||0))a=true;draw();return a}};
mods.push(hm);

/* ---------- the buttons */
var btn=all('[data-go]'),ver=all('.verdict'),ask=$('ask'),again=$('again'),pause=$('pause'),first='Which of these gets the 0?';
function show(n){now=n;$('say').hidden=!!n;$('own').style.visibility=n?'hidden':'';
 ver.forEach(function(v){var y=+v.getAttribute('data-n')===n;v.hidden=!y;v.classList.toggle('stampd',y)});
 btn.forEach(function(b){b.setAttribute('aria-pressed',String(+b.getAttribute('data-go')===n))});
 again.hidden=!n;take.hidden=n===1||n===3;if(take.hidden){Tug=null;off()}ask.textContent=first;perform(n);
 /* the word's orange plate knocks into place when the thing it reports lands */
 var last=act.q.length&&act.q[act.q.length-1].at;ver.forEach(function(v){if(!v.hidden)v.style.setProperty('--d',Math.max(0,(last-(n%2?475:280))/1000)+'s')})}
btn.forEach(function(b){b.addEventListener('click',function(){var n=+b.getAttribute('data-go');show(n===now?0:n);see()})});
/* the claw is at the top of the print: bring it into view when it is about to act */
function see(){var u=hero.offsetWidth?hero.getBoundingClientRect().top:0;if(u<-24)scrollTo({top:0,behavior:calm()?'auto':'smooth'})}
again.addEventListener('click',function(){var b=btn[now-1];show(0);if(b)b.focus({preventScroll:true})});
document.addEventListener('keydown',function(e){if(e.key==='Escape'&&now)show(0)});
pause.addEventListener('click',function(){paused=!paused;pause.textContent=paused?'Play motion':'Pause motion';
 if(paused){clearTimeout(idleT);idl.stop();for(var x in Ii)Ii[x]=0;Pt.w=0;Pt.lean=0;off();more2.forEach(function(m){if(m.hush)m.hush()})}else idle(150);wake()});

/* ================= further down */
var more2=[],NS='http://www.w3.org/2000/svg';
function mod(sel,make){var e=typeof sel==='string'?document.querySelector(sel):sel;if(!e)return;var m=make(e);m.el=e;m.t=m.b=-1e6;more2.push(m);mods.push(m)}
function G(p){var g=document.createElementNS(NS,'g');if(p)p.appendChild(g);return g}
function little(p){var g=G(p),b=el.b0.cloneNode(true);b.removeAttribute('id');b.removeAttribute('transform');g.setAttribute('class','baby');g.appendChild(b);
 var body=b.lastElementChild,l=b.firstElementChild;while(body.firstChild)b.appendChild(body.firstChild);b.removeChild(body);l.setAttribute('d',baseLegs);g.style.display='none';return {g:g,b:b,pose:Small(b)}}
var baseLegs=el.b0.firstElementChild.getAttribute('d');
function box(e){var r=e.getBoundingClientRect();return {t:r.top+scrollY,b:r.bottom+scrollY,h:r.height,l:r.left,w:r.width}}
/* cut one path into its separate gouges */
function split(p){var a=p.getAttribute('d').split('Z').filter(Boolean).map(function(d){var q=pts(d),x=0,y=0;q.forEach(function(o){x+=o[0]/q.length;y+=o[1]/q.length});return {d:d+'Z',x:x,y:y}});return a}

/* ---------- the codes push up through the sand; one small crab walks the trail into the 3 */
mod('.sand',function(sec){
 var sink=[92,122,132,136],ds=['.c0','.c1','.c2','.c3'].map(function(q,i){var li=sec.querySelector(q),gn=li.querySelector('.gn'),d=split(gn.firstElementChild),sets=[[],[],[]],h=i===3;
  d.forEach(function(o,n){sets[n%3].push(o.d)});var old=gn.firstElementChild;sets.forEach(function(s){var p=old.cloneNode(false);p.setAttribute('d',s.join(''));gn.appendChild(p)});gn.removeChild(old);
  var o={svg:li.querySelector('svg'),g:li.querySelector('.dig'),gn:[].slice.call(gn.children),p:spr(h?46:78,h?7:9.5),r:spr(h?44:70,h?4.6:6),sink:sink[i],s:i%2?1:-1};
  function knock(e){if(calm()||paused&&e.type==='pointerenter')return;var r=o.svg.getBoundingClientRect();o.r.v+=(e.clientX<r.left+r.width/2?1:-1)*(h?26:46);o.p.v-=.5;wake()}
  li.addEventListener('pointerenter',function(e){if(e.pointerType==='mouse')knock(e)});li.addEventListener('click',knock);return o});
 var tr=sec.querySelector('.trk'),old=tr.firstElementChild,m=split(old),steps=[];for(var i=0;i<m.length;i+=6){var six=m.slice(i,i+6),p=old.cloneNode(false);p.setAttribute('d',six.map(function(o){return o.d}).join(''));steps.push({p:p,x:six[0].x-10,y:six.reduce(function(a,o){return a+o.y/6},0)})}
 steps.forEach(function(s){tr.insertBefore(s.p,old)});tr.removeChild(old);steps.reverse();
 var kid=little(tr),kx=-90,kv=0,ph=0,far=-90;
 function ty(x){var a=steps[0],b=steps[steps.length-1];for(var i=1;i<steps.length;i++)if(steps[i].x>=x){a=steps[i-1];b=steps[i];break}return x<=steps[0].x?steps[0].y:a.y+(b.y-a.y)*clamp((x-a.x)/(b.x-a.x||1),0,1)}
 var me={meas:function(){ds.forEach(function(o){o.k=box(o.svg)});me.w=sec.clientWidth/1440},
  step:function(dt){var go=false;ds.forEach(function(o,i){var q=clamp((sy+vh*.98-(o.k.t+o.k.h*.12))/Math.min(vh*.44,o.k.h*.9+120),0,1);o.p.t=q*q*(3-2*q);o.r.t=(1-o.p.t)*o.s*-9;
    if(sstep(o.p,dt))go=true;if(sstep(o.r,dt))go=true;var v=Math.abs(o.p.v)+Math.abs(o.r.v)*.022;
    T(o.g,o.p.x===1&&!o.r.x?'':'translate(0 '+N((1-Math.min(o.p.x,1.1))*o.sink)+') rotate('+N(o.r.x)+' 0 108)');
    o.gn.forEach(function(g,n){T(g,v>.01?'translate('+N(Math.min(5,v*3)*(n-1))+' '+N(-Math.min(15,v*(4+n*4)))+')':'')})});
   if(!mq.matches){var goal=-90+(752+90)*clamp((sy+vh*.94-(me.t+960*me.w))/(vh*.62),0,1),w=clamp((goal-kx)*6,-820,820);kv+=clamp(w-kv,-3600*dt,3600*dt);
    if(Math.abs(goal-kx)<.6&&Math.abs(kv)<14){kx=goal;kv=0}else{go=true;kx+=kv*dt;if(kx>752){if(kv>90){ds[3].r.v+=clamp(kv*.085,6,30);ds[3].p.v+=.3}kx=752;kv=-kv*.35}}
    ph+=Math.abs(kv)*dt*.075;far=Math.max(far,kx);kid.g.style.display=kx>-88?'':'none';var am=clamp(Math.abs(kv)/160,0,1);
    T(kid.g,'translate('+N(kx)+' '+N(ty(kx)+22)+') scale(1.25)');kid.pose(ph,N(am));
    steps.forEach(function(s){set(s.p,'opacity',s.x<far-24||s.x>790?null:0)})}
   return go},
  quiet:function(){ds.forEach(function(o){T(o.g,'');o.gn.forEach(function(g){T(g,'')});o.p.x=o.p.t=1;o.p.v=o.r.x=o.r.t=o.r.v=0});kid.g.style.display='none';steps.forEach(function(s){set(s.p,'opacity',null)})}};
 return me});

/* ---------- another one runs along the edge of the shell, and the shell gives a little */
var rims=all('.rim').slice(0,2);
mod(rims[0],function(svg){var edge=pts(svg.querySelector('.kl').getAttribute('d')),kid=little(svg),x=1e9,v=0,ph=0,h=spr(120,8),was=false;
 function ey(a){for(var i=1;i<edge.length;i++)if(edge[i][0]>=a){var p=edge[i-1],q=edge[i];return p[1]+(q[1]-p[1])*(a-p[0])/(q[0]-p[0])}return 100}
 var me={meas:function(){},step:function(dt){var s=me.b-me.t>1?(me.b-me.t)/160:1,half=vw/s/2+70/s,q=clamp((sy+vh*.99-me.b+(me.b-me.t)*.4)/(vh*1.02),0,1),goal=1440+half-2*half*q,go=false;
   if(x>1e8)x=goal;var w=clamp((goal-x)*6,-900/s,900/s);v+=clamp(w-v,-4200/s*dt,4200/s*dt);if(Math.abs(goal-x)<.7&&Math.abs(v)<12){x=goal;v=0}else{x+=v*dt;go=true}
   var see=sy+vh*.93>me.t;if(see&&!was)h.v+=.95;was=see;if(sstep(h,dt))go=true;
   svg.style.overflow='visible';kid.g.style.display=q>0&&q<1?'':'none';ph+=Math.abs(v)*s*dt*.1;var z=(mq.matches?.72:1.05)/s;
   T(kid.g,'translate('+N(x)+' '+N(ey(x)+3/s)+') scale('+N(z)+')');kid.pose(ph,N(clamp(Math.abs(v)*s/150,0,1)));
   svg.style.transformOrigin='50% 100%';svg.style.transform=h.x?'scaleY('+(1+h.x).toFixed(4)+')':'';return go},
  quiet:function(){kid.g.style.display='none';svg.style.overflow=svg.style.transform='';h.x=h.v=0}};return me});

/* ---------- proof: the zeros are printed late, the cuts lie in the shell like scales */
all('.two>div').forEach(function(col,ci){mod(col,function(){
 var z=col.querySelector('.big0'),zc=z.children,p=spr(230,11.5,1),down=false,cs=col.querySelector('.cuts'),cut=[],sent=false;
 all('path',cs).forEach(function(o,w){var q=split(o),f=document.createDocumentFragment();q.forEach(function(u){var e=o.cloneNode(false);e.setAttribute('d',u.d);f.appendChild(e);cut.push({e:e,x:u.x,y:u.y,w:w,t:9,a:0})});cs.insertBefore(f,o);cs.removeChild(o)});
 /* a push at x,y runs outward through the cuts */
 function push(x,y,a,r){cut.forEach(function(u){var d=Math.hypot(u.x-x,u.y-y);if(r&&d>r)return;var s=a*(r?1-d/r*.7:1);if(u.t<.12&&u.a>=s)return;u.t=-d/(r?900:720);u.a=s;u.s=u.x<x?-1:1});wake()}
 function at(e,a,r){var b=cs.getBoundingClientRect(),k=580/b.width;push((e.clientX-b.left)*k,(e.clientY-b.top)*k,a,r)}
 cs.addEventListener('pointermove',function(e){if(!calm()&&!paused&&e.pointerType==='mouse')at(e,.7,74)},{passive:true});
 cs.addEventListener('click',function(e){if(!calm())at(e,1.2)});
 var me={meas:function(){me.z=box(z);me.c=box(cs)},step:function(dt){var go=false;
   if(!down&&sy+vh*.88>me.z.t+me.z.h*.6){down=true;p.t=0;p.v=-9}else if(down&&sy+vh<me.z.t){down=false;p.x=p.t=1;p.v=0}
   if(sstep(p,dt))go=true;var m=p.x;T(zc[0],'translate('+N(8-9*m)+' '+N(7+9*m)+')');T(zc[1],m?'translate('+N(-11*m)+' '+N(8*m)+')':'');T(zc[2],'translate('+N(-1.5+10*m)+' '+N(-1-9*m)+')');
   if(!sent&&sy+vh*.86>me.c.t+me.c.h*.5){sent=true;push(ci?600:-20,190,1)}else if(sent&&sy+vh<me.c.t)sent=false;
   cut.forEach(function(u){if(u.t>1.3){return}u.t+=dt;go=true;if(u.t<0)return;if(u.t>1.3){T(u.e,'');return}
    var d=Math.exp(-u.t*4.2)*u.a,s=Math.sin(u.t*15);T(u.e,u.w?'translate('+N(u.x)+' '+N(u.y-9*d*Math.max(0,s))+') rotate('+N(u.s*s*d*62)+') scale('+N(1+.55*d*Math.abs(s))+') translate('+N(-u.x)+' '+N(-u.y)+')':'rotate('+N(u.s*s*d*48)+' '+N(u.x)+' '+N(u.y)+')')});
   return go},
  quiet:function(){T(zc[0],'translate(8 7)');T(zc[1],'');T(zc[2],'translate(-1.5 -1)');cut.forEach(function(u){T(u.e,'');u.t=9});p.x=p.v=p.t=0;down=sent=true}};return me})});

/* ---------- the answers slide in, and a small crab looks over each one */
all('.asks li').forEach(function(li,i){mod(li,function(){var a=li.querySelector('.a'),kid=a.querySelector('use'),s=i%2?-1:1,x=spr(150,17,1),y=spr(190,9,1),r=spr(150,8),up=false;
 function duck(e){if(calm()||paused&&e.type==='pointerenter'||!up)return;y.v+=9;r.v+=s*150;wake()}
 a.addEventListener('pointerenter',function(e){if(e.pointerType==='mouse')duck(e)});a.addEventListener('click',duck);
 var me={meas:function(){me.k=box(a)},step:function(dt){var see=sy+vh*.9>me.k.t+me.k.h*.3;
   if(see!==up){up=see;x.t=up?0:1;if(up)r.v+=s*120}
   y.t=up&&x.x<.12?0:1;var go=sstep(x,dt);if(sstep(y,dt))go=true;if(sstep(r,dt))go=true;
   a.style.translate=x.x?N(x.x*vw*(mq.matches?1.05:.58))+'px 0':'';T(kid,y.x||r.x?'translate(0 '+N(Math.max(-.18,y.x)*104)+') rotate('+N(r.x)+')':'');return go},
  quiet:function(){a.style.translate='';T(kid,'');x.x=x.t=x.v=y.x=y.t=y.v=r.x=r.v=r.t=0;up=true}};return me})});

/* ---------- each ability is a leg, and the legs walk as you go down */
var walk=[];
all('.legs li').forEach(function(li,i){mod(li,function(){var svg=li.querySelector('svg'),toe=li.querySelector('.toe'),s=i%2?1:-1,x=spr(190,19,1),y=spr(230,17),r=spr(170,9.5),down=false;
 function tap(e){if(calm()||paused&&e.type==='pointerenter')return;r.v-=330;y.v-=90;wake()}
 li.addEventListener('pointerenter',function(e){if(e.pointerType==='mouse')tap(e)});li.addEventListener('click',tap);
 var me={x:x,meas:function(){},step:function(dt){var q=clamp((sy+vh*1.04-me.t)/Math.min(vh*.2,230),0,1);x.t=1-q*q*(3-2*q);var go=sstep(x,dt),D=mq.matches?vw*.62:vw*.4;
   y.t=Math.min(1,Math.max(0,x.x)*2.4)*(mq.matches?9:16);r.t=clamp(x.x*34,-4,24);
   if(!down&&x.x<.03){down=true;y.v+=170;r.v-=250;if(walk[i-1])walk[i-1].x.v+=.42}else if(down&&x.x>.2)down=false;
   if(sstep(y,dt))go=true;if(sstep(r,dt))go=true;
   svg.style.translate=x.x||y.x?N(x.x*D*s)+'px '+N(y.x)+'px':'';T(toe,r.x?'rotate('+N(r.x)+' 2404 84)':'');return go},
  quiet:function(){svg.style.translate='';T(toe,'');x.x=x.t=x.v=y.x=y.v=y.t=r.x=r.v=r.t=0;down=true}};walk.push(me);return me})});

/* ---------- twenty questions, twenty small crabs. They sit low in the sand and stand up when you arrive; all of them always show */
all('.ten').forEach(function(svg,si){mod(svg,function(){var q=all('.q',svg).map(function(e,i){return {g:e.firstElementChild,x:+e.getAttribute('transform').match(/\d+/)[0],p:spr(rnd(170,260),rnd(8,11),1),r:spr(150,8),w:.06+((i*7+si*3)%10)*.07,t:0}}),up=false;
 function low(o,s){o.p.t=.9;o.t=s}
 function near(e,all){var b=svg.getBoundingClientRect(),x=(e.clientX-b.left)*1040/b.width;q.forEach(function(o){var d=Math.abs(o.x-x);if(d<54&&o.t<=0)low(o,.55);else if(all&&d<170){o.p.v-=6;o.r.v+=(o.x>x?1:-1)*70}});wake()}
 svg.addEventListener('pointermove',function(e){if(e.pointerType==='mouse'&&!paused&&!calm())near(e)},{passive:true});svg.addEventListener('click',function(e){if(!calm())near(e,true)});
 return {meas:function(){},step:function(dt){var m=this,go=false;if(!up&&sy+vh*.9>m.b){up=true;q.forEach(function(o){o.t=o.w})}else if(up&&sy+vh<m.t){up=false;q.forEach(function(o){o.p.x=o.p.t=1;o.p.v=o.t=0})}
   q.forEach(function(o,i){if(o.t>0){go=true;o.t-=dt;if(o.t<=0){o.p.t=0;o.r.v+=(i%2?1:-1)*60}}if(sstep(o.p,dt))go=true;if(sstep(o.r,dt))go=true;
    T(o.g,o.p.x||o.r.x?'translate(0 '+N(o.p.x*33)+') rotate('+N(o.r.x)+')':'')});return go},
  quiet:function(){q.forEach(function(o){o.p.x=o.p.t=o.p.v=o.r.x=o.r.v=o.t=0;T(o.g,'')});up=true}}})});

/* ---------- how it works: each step is acted out once, and again if you ask */
all('.how li').forEach(function(li,i){mod(li,function(){var kd=li.querySelector('.kd>g'),pr=li.querySelector('.pr'),map=li.querySelector('.map'),o={x:0,y:0,m:0,h:0},L=new Line(function(){return o}),r=spr(130,8),b=spr(260,11),k=spr(170,9),was=false,far=0;
 function run(){L.play(i===0?[c(0,1,{x:-74}),c(30,520,{x:6},sine),on(520,function(){r.v+=95;k.v-=90}),c(560,200,{x:0},back),hop(900,170,'y',13),hop(1120,170,'y',9),on(1290,function(){r.v-=45})]:
   i===1?[c(0,1,{x:-74}),c(30,560,{x:8},sine),on(560,function(){b.v+=2.6;k.v+=80}),c(600,220,{x:0},back),c(860,110,{h:5}),hop(970,420,'m',46),c(970,90,{h:0},out),on(1390,function(){k.v-=60;b.v+=1.4}),hop(1395,130,'m',7)]:
   [hop(0,210,'y',22),on(190,function(){r.v-=130}),hop(330,230,'y',30),on(540,function(){r.v+=110;k.v+=70}),hop(720,150,'y',8)]);wake()}
 li.addEventListener('pointerenter',function(e){if(e.pointerType==='mouse'&&!paused&&!calm()&&!L.busy())run()});li.addEventListener('click',function(){if(!calm())run()});
 return {hush:function(){L.stop();o.x=o.y=o.m=o.h=0},meas:function(){},step:function(dt){var m=this;if(!was&&sy+vh*.84>(m.t+m.b)/2){was=true;run()}else if(was&&sy+vh<m.t)was=false;
   var x0=o.x,go=L.step(dt);[r,b,k].forEach(function(s){if(sstep(s,dt))go=true});far+=Math.abs(o.x-x0);var w=o.x?Math.sin(far*.16):0;
   T(kd,o.x||o.y||k.x||o.h?'translate('+N(o.x)+' '+N(o.y+o.h-Math.abs(w)*4)+') rotate('+N(k.x+w*5)+')':'');
   T(pr,i===1?(b.x?'translate(0 118) scale(1 '+N(1-b.x)+') translate(0 -118)':''):(r.x?'rotate('+N(r.x)+' '+(i?'136 108':'152 118')+')':''));
   if(map)T(map,o.x||o.m||k.x||o.h?'translate('+N(o.x)+' '+N(o.m+o.h-Math.abs(w)*4)+') rotate('+N(k.x*.8+w*4+o.m*-.25)+' 46 60)':'');return go},
  quiet:function(){L.stop();o.x=o.y=o.m=o.h=0;[r,b,k].forEach(function(s){s.x=s.v=0});T(kd,'');T(pr,'');if(map)T(map,'');was=true}}})});

/* ---------- eyes over the edge */
mod('.ways',function(sec){var pk=sec.querySelector('.peek'),g=all('.pk',pk),f=g.map(eye),o,L=new Line(function(){return o}),e=[spr(120,11),spr(105,10)],gz=[spr(130,20),spr(130,20)],up=false,ptr=false;
 function base(){return {a:0,b:0,x:0,y:0,l:.5,m:.5}}o=base();
 function rise(){L.play([c(60,1,{b:.42,x:-.4,y:-.1}),c(80,160,{m:-.2}),c(640,140,{x:.36}),c(950,1,{a:1}),c(1020,1,{b:1}),c(1000,170,{l:0,m:0,x:-.46,y:-.3}),c(1500,420,{y:.12},sine),c(2050,70,{l:1,m:1},heavy),c(2150,130,{l:0,m:0}),c(2500,170,{x:0,y:0}),c(3500,70,{l:1,m:1},heavy),c(3600,130,{l:0,m:0})])}
 function duck(){if(calm()||L.busy()&&L.t<1000)return;L.play([c(0,60,{l:-.4,m:-.4}),c(50,1,{a:.12,b:.12}),c(120,120,{l:.5,m:.5}),c(700,1,{a:.5}),c(720,120,{l:0}),c(1150,1,{a:1}),c(1260,1,{b:1}),c(1280,140,{m:0}),c(1700,70,{l:1,m:1},heavy),c(1790,130,{l:0,m:0})]);wake()}
 pk.addEventListener('click',duck);
 function to(x,y){var r=pk.getBoundingClientRect(),dx=x-r.left-r.width/2,dy=y-r.top-r.height*.37,d=Math.hypot(dx,dy)||1,m=Math.min(1,d/(r.width*.4));gz[0].t=dx/d*.46*m;gz[1].t=dy/d*.42*m;ptr=true;wake()}
 sec.addEventListener('pointermove',function(v){if(v.pointerType==='mouse'&&!paused&&!calm())to(v.clientX,v.clientY)},{passive:true});
 sec.addEventListener('pointerdown',function(v){if(v.pointerType!=='mouse'&&!calm())to(v.clientX,v.clientY)},{passive:true});
 sec.addEventListener('pointerleave',function(){ptr=false;gz[0].t=gz[1].t=0;wake()});
 var me={hush:function(){L.stop();o=mix(base(),{a:up?1:0,b:up?1:0,l:0,m:0});ptr=false;gz[0].t=gz[1].t=0},meas:function(){me.k=box(pk)},step:function(dt){
   if(!up&&sy+vh*.94>me.k.t+me.k.h*.42){up=true;if(paused)o=mix(base(),{a:1,b:1,l:0,m:0});else rise()}else if(up&&sy+vh<me.k.t){up=false;L.stop();o=base()}
   var go=L.step(dt);e[0].t=o.a;e[1].t=o.b;[e[0],e[1],gz[0],gz[1]].forEach(function(s){if(sstep(s,dt))go=true});
   g.forEach(function(n,i){T(n,e[i].x===1?'':'translate('+N((e[i].v)*(i?-3:3))+' '+N((1-e[i].x)*232)+')')});
   var px=clamp(gz[0].x+o.x,-.47,.47),py=clamp(gz[1].x+o.y,-.42,.42);f[0](clamp(o.l,-.5,1.05),0,px,py);f[1](clamp(o.m,-.5,1.05),0,px,py);return go},
  quiet:function(){L.stop();g.forEach(function(n){T(n,'')});f.forEach(function(n){n(0,0,0,0)});e[0].x=e[1].x=e[0].t=e[1].t=1;e[0].v=e[1].v=0;gz.forEach(function(s){s.x=s.v=s.t=0});up=true;o=mix(base(),{a:1,b:1,l:0,m:0})}};return me});

/* ---------- and it walks off, sideways */
var leave=function(){};
mod('.off',function(sec){var svg=sec.querySelector('.back'),parts={L:$('bL'),R:$('bR'),E:$('bE'),S:$('bS')},st=G(),tr=sec.querySelector('.trk'),old=tr.firstElementChild,marks=split(old),x=null,v=0,far=-1e9,here=false,
  o={X:0,Y:0,ra:0,la:0,ex:0},L=new Line(function(){return o}),by=spr(170,12),ra=spr(95,8),la=spr(80,7),ex=spr(150,9),mx=spr(300,13);
 var lg=new Legs(svg,{k:1,str:74,up:58,dur:.14,plant:function(){by.v+=34;ex.v+=20}});
 var groups=[];for(var i=0;i<marks.length;i+=6){var p=old.cloneNode(false);p.setAttribute('d',marks.slice(i,i+6).map(function(m){return m.d}).join(''));tr.insertBefore(p,old);groups.push({p:p,x:marks[i].x})}tr.removeChild(old);
 var ink=all('.lgs g[transform],#bS>g[transform]',svg).map(function(e){return [e,e.getAttribute('transform')]});
 function greet(){if(!paused)L.play([c(300,260,{ra:-11},back),c(420,150,{ex:-13}),c(760,150,{ra:-3},out),c(930,170,{ra:-12},back),c(1500,340,{ra:0},back),c(1500,200,{ex:0}),on(1650,function(){lg.march();lg.march()})])}
 leave=function(){if(calm())return;L.play([hop(0,240,'Y',46),c(0,150,{ra:-17,la:8},out),on(235,function(){by.v+=260;mx.v+=170;ra.v+=60;lg.march();lg.march();lg.march()}),c(300,130,{ra:4,la:0}),c(560,150,{X:-46,ex:16},sine),c(720,980,{X:1480},function(p){return p*p*(1.6-.6*p)}),
   c(2300,1,{ex:-14}),c(2300,900,{X:0},out),c(3150,200,{ra:-9},back),c(3400,300,{ra:0,ex:0},back)]);wake()};
 var me={hush:function(){L.stop();for(var k in o)o[k]=0},meas:function(){me.k=box(svg);var r=box(tr);me.u=me.k.w/1500;groups.forEach(function(q){q.px=r.l+q.x*r.w/1100})},step:function(dt){
   var q=clamp((sy+vh-me.k.t-me.k.h*.06)/(me.k.h*.86),0,1),run=(mq.matches?-(vw+90)/me.u:-56)*(1-q),go=L.step(dt);
   if(x===null)x=run+o.X;var goal=run+o.X,w=clamp((goal-x)*7,-2300,2300),v0=v;v+=clamp(w-v,-9000*dt,9000*dt);if(Math.abs(goal-x)<.6&&Math.abs(v)<16){x=goal;v=0}else{x+=v*dt;go=true}
   ex.v-=(v-v0)*.09;ra.v+=(v-v0)*.035;la.v+=(v-v0)*.03;
   if(q>.8&&!here){here=true;greet()}else if(here&&q<.1){here=false}
   ra.t=o.ra;la.t=o.la;ex.t=o.ex;[by,ra,la,ex,mx].forEach(function(s){if(sstep(s,dt))go=true});if(lg.step(dt,x,v))go=true;
   var Y=by.x+o.Y,b='translate('+N(x)+' '+N(Y)+')',rl=clamp(v*.0011,-1.6,1.6),bb=b+(rl?' rotate('+N(rl)+' 0 300)':'');
   lg.pose(function(p){var h=rot(p[0],p[1]-300,rl);return [h[0]+x,h[1]+300+Y]});T(parts.S,bb);T(parts.E,b+' translate('+N(ex.x)+' '+N(-Math.abs(ex.x)*.15)+') rotate('+N(ex.x*.35)+' 0 200)');
   T(parts.L,b+' rotate('+N(la.x)+' -390 330)');T(parts.R,b+' rotate('+N(ra.x)+' 285 200)');
   var m=mx.x;if(m!==me.m){me.m=m;ink.forEach(function(e){T(e[0],e[1]+(m?' translate('+N(m)+' '+N(-m*.6)+')':''))})}
   var cx=me.k.l+(300+x)*me.u;far=Math.max(far,cx);groups.forEach(function(q){set(q.p,'opacity',!mq.matches||q.px<far?null:0)});return go},
  quiet:function(){L.stop();for(var k in o)o[k]=0;x=0;v=0;lg.home();lg.pose(function(p){return p});for(var j in parts)T(parts[j],'');ink.forEach(function(e){T(e[0],e[1])});me.m=0;[by,ra,la,ex,mx].forEach(function(s){s.x=s.v=s.t=0});far=1e9;groups.forEach(function(q){set(q.p,'opacity',null)});here=true}};return me});

/* ================= size, scroll, tab, setting */
function measure(){vh=innerHeight;vw=document.documentElement.clientWidth;sy=scrollY;mods.forEach(function(m){var b=box(m.el);m.t=b.t;m.b=b.b;if(m.meas)m.meas()});wake()}
var gone=0;
addEventListener('scroll',function(){var d=scrollY-sy;sy=scrollY;if(calm())return;
 if(sy<hm.b){gone+=Math.abs(d);A.ey.v-=clamp(d,-30,30)*2.2*C.k;if(gone>64){gone=0;C.legs.march()}if(!idl.busy()&&!idl.w)idle()}else clearTimeout(idleT);wake()},{passive:true});
addEventListener('resize',measure);addEventListener('load',measure);
if('ResizeObserver' in window)new ResizeObserver(measure).observe(document.body);
document.addEventListener('visibilitychange',function(){if(document.hidden){cancelAnimationFrame(raf);raf=0;last=0;clearTimeout(idleT)}else{wake();idle()}});
function lay(){cancelAnimationFrame(raf);raf=0;last=0;act.stop();idl.stop();for(var x in Ii)Ii[x]=0;C=mq.matches?U:D;fixed();loose();C.lq=null;S=end(now);draw();
 pause.hidden=calm();measure();if(calm())more2.forEach(function(m){m.quiet()});else idle(500);wake()}
function hear(m,f){if(m.addEventListener)m.addEventListener('change',f);else m.addListener(f)}
hear(mq,lay);hear(still,lay);
lay();
if(!calm()&&scrollY<hm.b*.4&&!location.hash.replace('#top','')){enter()}

/* copy */
var said=$('copied');
$('copy').addEventListener('click',function(){
 var t=all('#cmds code').map(function(c){return c.textContent.replace(/\s+/g,' ').trim()}).join('\n')+'\n';
 function ok(){said.textContent='Copied.';leave()}
 function old(){var a=document.createElement('textarea');a.value=t;a.setAttribute('readonly','');a.style.cssText='position:fixed;top:0;left:0;opacity:0';document.body.appendChild(a);a.select();var r=false;try{r=document.execCommand('copy')}catch(e){}a.remove();$('copy').focus({preventScroll:true});
  if(r)ok();else{var g=document.createRange();g.selectNodeContents($('cmds'));var s=getSelection();s.removeAllRanges();s.addRange(g);said.textContent='Your browser didn’t allow that. The lines are selected, so you can copy them yourself.'}}
 if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(t).then(ok,old);else old()});

/* the short way down */
if('IntersectionObserver' in window){var seen={},go=$('go'),end2=$('build');
 var ob=new IntersectionObserver(function(es){es.forEach(function(e){seen[e.target.id]=e.isIntersecting});go.classList.toggle('on',!seen.top&&!seen.build)},{threshold:0,rootMargin:'0px 0px -12% 0px'});
 ob.observe(hero);ob.observe(end2)}else $('go').classList.add('on');
})();
