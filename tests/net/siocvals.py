import subprocess,re,sys
names=[l.strip() for l in open('sioc.names')]
SSH=['ssh','-p','2231','-i','/home/alxb421/fbsd-vm/id_ed25519','-o','IdentitiesOnly=yes','-o','StrictHostKeyChecking=no','-o','UserKnownHostsFile=/dev/null','-o','LogLevel=ERROR','alex@localhost']
hdr='''#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#include <net/if.h>
#include <net/if_var.h>
#include <net/if_media.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/in_var.h>
#include <netinet6/in6_var.h>
#include <netinet6/nd6.h>
#include <net/if_dl.h>
#include <stdio.h>
int main(void){
'''
def build(ns):
    s=hdr
    for n in ns: s+='#ifdef %s\nprintf("%s 0x%%lx\\n",(unsigned long)%s);\n#endif\n'%(n,n,n)
    return s+'return 0;}\n'
for it in range(40):
    src=build(names)
    r=subprocess.run(SSH+['cat > /tmp/nx/s3.c && cd /tmp/nx && cc -o s3 s3.c 2>&1'],input=src,capture_output=True,text=True)
    errs=[int(m.group(1)) for m in re.finditer(r's3\.c:(\d+):\d+: error',r.stdout)]
    if not errs: break
    lines=src.split('\n'); bad=set()
    for e in errs:
        for j in range(e-1,0,-1):
            m=re.match(r'#ifdef (\w+)',lines[j])
            if m: bad.add(m.group(1)); break
    print('drop',bad,file=sys.stderr)
    names=[n for n in names if n not in bad]
r=subprocess.run(SSH+['/tmp/nx/s3'],capture_output=True,text=True)
open('gen/sioc.public.txt','w').write(r.stdout)
print(len(r.stdout.splitlines()))
