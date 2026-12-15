#!/usr/bin/env python3
"""Kontrola Ubuntu serveru a bezpecna oprava sdileni Samba."""
import argparse
import grp
import hashlib
import ipaddress
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile

CONF = Path('/etc/samba/smb.conf')
DATA = Path('/data')
SHARE = DATA / 'sdilene'
ADMIN = ''
TEACHER = ''
GROUPS = ('spravce', 'studenti', 'ucitele')
GLOBAL = re.compile(r'^\s*\[\s*global\s*\]\s*(?:[#;].*)?$', re.I)
TARGET = re.compile(r'^\s*\[\s*sdilene\s*\]\s*(?:[#;].*)?$', re.I)
HEADER = re.compile(r'^\s*\[[^\]]+\]')
BLOCK = '''[sdilene]
   path = /data/sdilene
   browseable = yes
   guest ok = no
   read only = yes
   valid users = @spravce @ucitele @studenti
   write list = @spravce @ucitele
   inherit acls = yes
'''
MANAGED = {'path','browseable','browsable','guest ok','public','guest only',
           'read only','writeable','writable','valid users','write list',
           'read list','inherit acls','available','invalid users'}

def run(*cmd, must=True, capture=False, **kwargs):
    return subprocess.run(cmd, check=must, text=True, capture_output=capture, **kwargs)

def shown(*cmd):
    print('\n$', ' '.join(cmd), flush=True)
    if not shutil.which(cmd[0]):
        print('  Chybi prikaz:', cmd[0])
        return False
    return run(*cmd, must=False).returncode == 0

def out(*cmd):
    return run(*cmd, capture=True).stdout.strip()

def local_user(name):
    if not any(x.startswith(name + ':') for x in Path('/etc/passwd').read_text().splitlines()):
        return None
    return pwd.getpwnam(name)

def in_group(user, group):
    return grp.getgrnam(group).gr_gid in os.getgrouplist(user.pw_name, user.pw_gid)

def cfg(source):
    lines = source.splitlines(keepends=True)
    heads = [i for i, line in enumerate(lines) if HEADER.match(line)]
    globals_ = [i for i in heads if GLOBAL.match(lines[i])]
    targets = [i for i in heads if TARGET.match(lines[i])]
    if len(globals_) != 1 or len(targets) > 1:
        raise ValueError('Nestandardni konfigurace (chybi [global] nebo je sekce duplicitni). Beze zmen.')
    if any(re.match(r'^\s*(include|config backend|registry shares|config file)\s*=', l, re.I) or
           l.rstrip().endswith('\\') for l in lines):
        raise ValueError('Konfigurace pouziva externi soubory/registr nebo vice radku; beze zmen.')
    def end(i):
        return next((j for j in heads if j > i), len(lines))
    if targets:
        i = targets[0]
        clear = [l for l in lines[i+1:end(i)]
                 if l.split('=', 1)[0].strip().lower() not in MANAGED]
        if any(re.match(r'^\s*(copy|force user|force group|admin users|vfs objects)\s*=', l, re.I)
               for l in clear):
            raise ValueError('Sdileni ma vlastni identitu/opravneni/VFS; beze zmen.')
        while clear and not clear[-1].strip():
            clear.pop()
        lines[i:end(i)] = BLOCK.splitlines(keepends=True) + clear + ['\n']
    else:
        lines = source.rstrip().splitlines(keepends=True)
        if lines:
            lines[-1] += '\n'
        lines += ['\n', *BLOCK.splitlines(keepends=True), '\n']
    i = next(i for i, line in enumerate(lines) if GLOBAL.match(line))
    upto = next((j for j in range(i+1, len(lines)) if HEADER.match(lines[j])), len(lines))
    old = [l for l in lines[i+1:upto] if re.match(r'^\s*netbios name\s*=', l, re.I)]
    name = old[-1].partition('=')[2].split('#',1)[0].strip() if old else os.uname().nodename.split('.')[0]
    if len(name) > 15:
        rest = [l for l in lines[i+1:upto] if l not in old]
        short = 'SAMBA-' + hashlib.sha256(name.encode()).hexdigest()[:9].upper()
        lines[i+1:upto] = [f'   netbios name = {short}\n', *rest]
    return ''.join(lines)

def audit():
    for svc in ('ssh.service','ssh.socket','smbd','apache2','nginx','named','isc-dhcp-server','fail2ban','ufw'):
        state = run('systemctl','is-active',svc,must=False,capture=True).stdout.strip()
        boot = run('systemctl','is-enabled',svc,must=False,capture=True).stdout.strip()
        print(f'{svc:22} {state or "nezjisteno":12} start: {boot or "-"}')
    shown('ss','-lntup','( sport = :22 or sport = :2222 or sport = :445 or sport = :80 or sport = :53 or sport = :67 )')
    shown('ufw','status','verbose')
    shown('namei','-l',str(SHARE))
    shown('getfacl','-p',str(DATA),str(SHARE))
    if ADMIN:
        shown('id',ADMIN)
    shown('testparm','-s','--section-name=sdilene')
    if ADMIN and shutil.which('pdbedit'):
        registered = samba_has_admin()
        print('Samba ucet spravce:', 'existuje' if registered else 'chybi')
    shown('sshd','-t')
    shown('named-checkconf')
    if Path('/etc/dhcp/dhcpd.conf').exists():
        shown('dhcpd','-4','-t','-cf','/etc/dhcp/dhcpd.conf')
    shown('fail2ban-client','status','sshd')
    if shutil.which('curl'):
        shown('curl','-sS','--max-time','4','-o','/dev/null','-w','HTTP %{http_code}\\n','http://127.0.0.1/')
    print('\nKontrola nic nenastavuje. Bez --oprav se zadne sluzby nemeni.')

def samba_has_admin():
    records = out('pdbedit','-L')
    return any(line.split(':',1)[0] == ADMIN for line in records.splitlines())

def private_net(s):
    net = ipaddress.IPv4Network(s, strict=True)
    if not any(net.subnet_of(ipaddress.IPv4Network(n)) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
        raise argparse.ArgumentTypeError('Je potreba potvrzeny privatni IPv4 subnet/CIDR.')
    return str(net)

def check_directory(path):
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        raise RuntimeError(f'{path} neni obycejny adresar. Zastavuji.')
    if path.exists() and path.stat().st_uid != 0:
        raise RuntimeError(f'{path} nema vlastnika root; nejdrive zkontroluj vlastnictvi.')
    if path.exists() and path.stat().st_mode & stat.S_IWOTH:
        raise RuntimeError(f'{path} je zapisovatelny pro vsechny; zkontroluj ho rucne.')

def write_atomic(content, meta):
    with tempfile.NamedTemporaryFile(dir=CONF.parent, prefix='.oprava-', delete=False) as f:
        temp = Path(f.name)
        try:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
            os.fchmod(f.fileno(), stat.S_IMODE(meta.st_mode))
            os.fchown(f.fileno(), meta.st_uid, meta.st_gid)
            os.replace(temp, CONF)
        finally:
            temp.unlink(missing_ok=True)

def repair(args):
    admin = local_user(ADMIN)
    if admin is None or admin.pw_uid == 0:
        raise RuntimeError(f'Mistni ucet {ADMIN} chybi. Skript nezaklada noveho spravce ani nemeni sudo.')
    teacher = local_user(TEACHER) if TEACHER else None
    if TEACHER and (teacher is None or teacher.pw_uid in (0, admin.pw_uid)):
        raise RuntimeError('Ucitel musi byt samostatny existujici mistni ucet.')
    check_directory(DATA)
    check_directory(SHARE)
    if CONF.is_symlink():
        raise RuntimeError('smb.conf je symlink; neprepisuji.')
    packages = [p for p, cmd in [('samba','smbd'),('samba-common-bin','testparm'),
                                 ('acl','setfacl'),('smbclient','smbclient')] if not shutil.which(cmd)]
    if packages:
        run('apt-get','update')
        run('apt-get','install','-y',*packages)
    if CONF.is_symlink() or not CONF.is_file() or CONF.stat().st_uid != 0:
        raise RuntimeError('smb.conf neni mistni bezny soubor vlastneny rootem.')
    if out('testparm','-s','--section-name=global','--parameter-name=server role',str(CONF)) not in (
            'standalone server','auto'):
        raise RuntimeError('Samba neni samostatny server; konfiguraci nemenim.')
    original = CONF.read_bytes()
    meta = CONF.stat()
    candidate = cfg(original.decode('utf-8')).encode('utf-8')
    backup = Path(tempfile.mkdtemp(prefix='/root/zaloha-samba-'))
    (backup/'smb.conf').write_bytes(original)
    if SHARE.is_dir():
        (backup/'acl.txt').write_text(out('getfacl','-p',str(SHARE))+'\n')
    print('Zaloha konfigurace a pripadne ACL:', backup, flush=True)
    staged = backup/'navrh.conf'
    staged.write_bytes(candidate)
    run('testparm','-s',str(staged),stdout=subprocess.DEVNULL)
    if out('testparm','-s','--section-name=sdilene','--parameter-name=path',str(staged)) != str(SHARE):
        raise RuntimeError('Navrh Samba nevidi ve spravne ceste. Konfiguraci nemenim.')
    for group in GROUPS:
        try:
            grp.getgrnam(group)
        except KeyError:
            run('groupadd',group)
    for user, group in [(admin,'spravce'),(teacher,'ucitele')]:
        if user and not in_group(user,group):
            run('usermod','-aG',group,user.pw_name)
    if not DATA.exists():
        DATA.mkdir(mode=0o755)
    for user in filter(None,(admin,teacher)):
        if not run('runuser','-u',user.pw_name,'--','test','-x',str(DATA),must=False).returncode == 0:
            raise RuntimeError(f'Ucet {user.pw_name} nema pruchod pres /data. Rodicovska prava nemenim naslepo.')
    SHARE.mkdir(mode=0o775,exist_ok=True)
    run('chgrp','spravce',str(SHARE))
    run('chmod','2775',str(SHARE))
    run('setfacl','-m','g:studenti:r-x,g:ucitele:rwx,d:g:studenti:r-x,d:g:ucitele:rwx',str(SHARE))
    if not samba_has_admin() or args.nove_samba_heslo:
        if not sys.stdin.isatty():
            raise RuntimeError('Samba potrebuje zadat nove heslo. Spust opravu v interaktivnim terminalu.')
        print('Zadej nove, unikatni Samba heslo (nebude se zobrazovat).',flush=True)
        run('smbpasswd','-a',ADMIN)
    active = run('systemctl','is-active','--quiet','smbd',must=False).returncode == 0
    changed = candidate != original
    try:
        if CONF.read_bytes() != original:
            raise RuntimeError('smb.conf se behem kontroly zmenil. Zastavuji.')
        if changed:
            write_atomic(candidate,meta)
        if active and changed:
            run('systemctl','reload','smbd')
        if not active:
            run('systemctl','start','smbd')
        run('systemctl','is-active','--quiet','smbd')
    except (subprocess.CalledProcessError, OSError):
        if changed:
            write_atomic(original,meta)
            if active:
                run('systemctl','reload','smbd',must=False)
        raise
    run('systemctl','enable','smbd')
    if args.lan:
        run('ufw','allow','from',args.lan,'to','any','port','445','proto','tcp','comment','Samba LAN')
    else:
        print('Firewall nezmenen. Pokud chybi pravidlo TCP 445, pouzij --oprav --lan POTVRZENY_CIDR.')
    print('Opraveno na serveru. Otestuj z Windows prihlaseni a zapis jako spravce; student smi jen cist.')
    print('Volitelny mistni test (heslo se zadava az na vyzvu):')
    print(f'  smbclient //127.0.0.1/sdilene -U {ADMIN} -c ls')

def main():
    global ADMIN, TEACHER
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--oprav',action='store_true',help='Opravi Sambu, skupiny a ACL sdileni.')
    parser.add_argument('--nove-samba-heslo',action='store_true',help='Interaktivne zmeni i existujici Samba heslo.')
    parser.add_argument('--lan',type=private_net,help='Volitelne povoli SMB TCP 445 jen z potvrzene LAN.')
    parser.add_argument('--uzivatel', default=os.environ.get('SUDO_USER') or '', help='Existujici mistni ucet Samby (vychozi je volajici uzivatel sudo).')
    parser.add_argument('--ucitel', default='', help='Volitelny existujici ucet pro skupinu ucitele.')
    args = parser.parse_args()
    ADMIN, TEACHER = args.uzivatel, args.ucitel
    for name in (ADMIN, TEACHER):
        if name and not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]*', name):
            parser.error('Neplatne jmeno mistniho uctu.')
    if args.oprav and not ADMIN:
        parser.error('Zadej --uzivatel se jmenem existujiciho mistniho uctu.')
    if not args.oprav and (args.lan or args.nove_samba_heslo):
        parser.error('Tyto volby vyzaduji --oprav.')
    if os.geteuid() != 0:
        parser.error('Spust primo na Ubuntu pres sudo.')
    if 'ID=ubuntu' not in Path('/etc/os-release').read_text().splitlines():
        parser.error('Skript je urceny pro Ubuntu.')
    try:
        if args.oprav:
            repair(args)
        else:
            audit()
    except (OSError,ValueError,RuntimeError,subprocess.CalledProcessError) as e:
        print('Zastaveno:',e,file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    sys.exit(main())
