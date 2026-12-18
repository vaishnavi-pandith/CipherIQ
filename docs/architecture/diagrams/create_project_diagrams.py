from html import escape
from pathlib import Path
P=Path(__file__).parent
C={'blue':('#edf5fc','#5988b6','#205b91'),'purple':('#f4effa','#9478b6','#6d4b93'),'green':('#edf9f5','#5ca38e','#08745d'),'amber':('#fff8ea','#c49853','#976516'),'gray':('#f2f5f9','#cbd5e1','#435873')}
def start(h):
 return [f'<svg xmlns="http://www.w3.org/2000/svg" width="1600" height="{h}" viewBox="0 0 1600 {h}"><defs><marker id="arr" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0 L8 4 L0 8 Z" fill="context-stroke"/></marker></defs><rect width="1600" height="{h}" fill="#fff"/>']
def text(s,x,y,t,size=15,color='#263d56',weight='normal',anchor='middle'):
 s.append(f'<text x="{x}" y="{y}" font-family="Arial,Helvetica,sans-serif" font-size="{size}" fill="{color}" font-weight="{weight}" text-anchor="{anchor}">{escape(t)}</text>')
def box(s,x,y,w,h,title,lines,kind='blue'):
 fill,stroke,tc=C[kind];s.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>');text(s,x+w/2,y+27,title,17,tc,'bold')
 for i,line in enumerate(lines):text(s,x+w/2,y+49+i*17,line,13)
def panel(s,x,y,w,h,title,kind='gray',dash=False):
 fill,stroke,tc=C[kind];s.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{fill}" stroke="{stroke}" stroke-width="1.5" {"stroke-dasharray=\"7 5\"" if dash else ""}/>');text(s,x+18,y+24,title,13,tc,'bold','start')
def arrow(s,path,kind='blue',dash=False):
 s.append(f'<path d="{path}" fill="none" stroke="{C[kind][1]}" stroke-width="2.4" marker-end="url(#arr)" {"stroke-dasharray=\"7 5\"" if dash else ""}/>')
def heading(s,title,sub):
 text(s,45,45,title,30,'#173b60','bold','start');text(s,45,72,sub,15,'#5d7186','normal','start')
def save(s,name):
 s.append('</svg>'); (P/(name+'.svg')).write_text(''.join(s))

s=start(950);heading(s,'CipherIQ | Migration workflow','Current implementation: a guided, evidence-led workflow demonstrated on synthetic enterprise email')
panel(s,30,96,1540,375,'01 / SECURITY CONTROL PLANE  ·  FROM OBSERVATION TO AUTHORIZED ACTION')
xs=[50,350,650,950,1250]
items=[('1  Discover',['Upload authorized capture','Reconstruct mail sessions'],'blue'),('2  Assess',['Apply TLS / SMTP rules','Risk, HNDL and anomalies'],'blue'),('3  Investigate',['Link assets and evidence','GraphRAG + six agents'],'purple'),('4  Plan',['Propose scoped actions','Review prerequisites'],'purple'),('5  Approve',['Human approves exact plan','Operator executes'],'amber')]
for x,(t,l,k) in zip(xs,items):box(s,x,145,260,100,t,l,k)
for x in [310,610,910,1210]:arrow(s,f'M {x} 195 H {x+38}', 'amber' if x==1210 else 'blue')
box(s,350,320,360,100,'7  Report & review',['Export JSON / HTML / PDF','Audit trail and residual risk'],'blue')
box(s,870,320,360,100,'6  Independently verify',['Compare observations and receipts','Separate message and transport'],'green')
arrow(s,'M 1380 245 V 370 H 1232','green');arrow(s,'M 870 370 H 712','green')
text(s,795,455,'Unknown evidence remains unknown; a successful message check does not close a transport finding.',14,'#65758a')
panel(s,30,495,1540,295,'02 / PROTECTED EMAIL DATA PLANE  ·  CURRENT DEMONSTRATION','green',True)
for x,t,l in [(50,'Alice | trusted endpoint',['Compose, encrypt and sign locally','Private keys remain local']),(500,'Existing mail infrastructure',['Postfix SMTP relay → Dovecot IMAP','Protected envelope is stored']),(950,'Bob | trusted endpoint',['Retrieve, verify and decrypt locally','Private keys remain local'])]: box(s,x,550,400,90,t,l,'green')
arrow(s,'M 450 595 H 498','green');arrow(s,'M 900 595 H 948','green');text(s,475,578,'ciphertext',12,'#08745d');text(s,925,578,'ciphertext',12,'#08745d')
text(s,800,698,'Hybrid profile: ML-KEM-768 + X25519  →  HKDF-SHA256  →  AES-256-GCM  |  ML-DSA-65 signature',16,'#08745d','bold')
text(s,800,728,'Public-key directory supplies public identities and capabilities; plaintext and private keys stay at endpoints.',14,'#435873')
text(s,800,759,'Held or tampered messages do not silently downgrade. Independent verification requires sufficient evidence.',14,'#435873')
panel(s,30,814,1540,92,'03 / DEMO INTERPRETATION','gray')
text(s,50,869,'Solid arrows = workflow or protected-mail flow.   |   Email is the current end-to-end vertical; other protocols are future scope.',16,'#435873','normal','start')
save(s,'cipheriq-workflow')

s=start(1080);heading(s,'CipherIQ | Mid-level system architecture','Logical components and interactions · Sprint 4 implementation · isolated email lab')
panel(s,30,96,1540,520,'01 / SECURITY CONTROL PLANE')
box(s,50,145,245,98,'React + Vite console',['Dashboard · graph · agents','Approvals · secure mail · reports'],'blue')
box(s,355,145,220,98,'FastAPI gateway',['REST + WebSockets','Authentication · tenant RBAC'],'blue')
box(s,635,145,395,98,'LangGraph orchestration',['Recon · Risk · Threat intelligence','Compliance · Remediation · Verification'],'purple')
box(s,1090,145,405,98,'Policy & approval gateway',['Typed plan · scope and compatibility','Exact plan hash · human approval'],'amber')
for a,b in [(295,353),(575,633),(1030,1088)]:arrow(s,f'M {a} 194 H {b}','amber' if a==1030 else 'blue')
box(s,50,330,280,104,'Network forensics',['Authorized PCAP · TLS / SMTP','Session reconstruction · rules'],'blue')
box(s,375,330,250,104,'Risk & ML',['Posture · HNDL · roadmap','Rules + Isolation Forest'],'blue')
box(s,670,330,335,104,'GraphRAG retrieval',['Graph + full-text + vector search','Tenant-scoped evidence paths'],'purple')
box(s,1050,330,240,104,'Execution gateway',['Approved scoped actions','Job and action status'],'amber')
box(s,1330,330,195,104,'Verification',['Receipts · findings','Before / after evidence'],'green')
arrow(s,'M 330 382 H 373');arrow(s,'M 1290 382 H 1328','green');arrow(s,'M 190 434 V 483','blue');arrow(s,'M 745 434 V 483','purple',True)
arrow(s,'M 465 243 V 288 H 190 V 328','blue');text(s,270,281,'capture upload',12,'#205b91')
arrow(s,'M 835 243 V 328','purple');text(s,849,286,'scoped tools',12,'#6d4b93','normal','start')
arrow(s,'M 1290 243 V 285 H 1170 V 328','amber');text(s,1265,280,'approved plan',12,'#976516')
box(s,50,485,340,83,'PostgreSQL + outbox',['Tenant records · findings · approvals'],'gray')
box(s,440,485,340,83,'Graph projector + Neo4j',['Project events · assets · standards'],'purple')
box(s,830,485,315,83,'Evidence object store',['Hash-addressed local storage'],'gray')
box(s,1195,485,330,83,'Reports & audit',['Snapshots · JSON / HTML / PDF'],'blue')
arrow(s,'M 390 526 H 438','purple');text(s,415,514,'events',11,'#6d4b93');arrow(s,'M 1360 434 V 483','green')
text(s,785,600,'Logical links shown; all control-plane access is tenant-scoped and subject to role / policy checks.',13,'#65758a')
panel(s,30,640,1540,245,'02 / PROTECTED EMAIL DATA PLANE  ·  CURRENT DEMONSTRATION','green',True)
box(s,50,690,330,98,'Alice endpoint',['Local key store · encrypt + sign','SMTP submission bridge'],'green')
box(s,455,690,380,98,'Existing mail infrastructure',['Postfix SMTP relay','Dovecot mail store / IMAP'],'green')
box(s,910,690,330,98,'Bob endpoint',['Local key store · verify + decrypt','IMAP receiving adapter'],'green')
box(s,1300,690,225,98,'Public key directory',['Public bundles only','Trust + capability'],'blue')
arrow(s,'M 380 739 H 453','green');arrow(s,'M 835 739 H 908','green');text(s,417,721,'protected MIME',11,'#08745d');text(s,872,721,'protected MIME',11,'#08745d')
arrow(s,'M 1300 804 H 1075 V 789','blue',True);arrow(s,'M 1300 828 H 215 V 789','blue',True);text(s,800,853,'Dashed blue: public key / capability lookup. Local endpoint plaintext and private keys never enter the control plane.',13,'#435873')
panel(s,30,910,1540,122,'03 / RUNTIME & BOUNDARIES','gray')
text(s,50,961,'Docker Compose lab  |  PostgreSQL  |  Neo4j  |  Backend + frontend  |  Postfix + Dovecot  |  Alice + Bob endpoints',15,'#253d58','bold','start')
text(s,50,991,'Background jobs use FastAPI BackgroundTasks + PostgreSQL; evidence uses a local object-store adapter. Redis and MinIO are not in the current lab stack.',13,'#52687f','normal','start')
text(s,50,1014,'Verification can be unknown without independent receipts. Protecting a message does not upgrade its transport connection.',13,'#52687f','normal','start')
save(s,'cipheriq-midlevel-architecture')
