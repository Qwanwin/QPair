import re, subprocess, sys, tempfile, zipfile
from pathlib import Path

apksigner, targets = sys.argv[1], sys.argv[2:]

def check(apk, label):
    # --min-sdk-version 21: default verify uses manifest minSdk (26) and reports v1 false even when JAR signing is present
    out = subprocess.run([apksigner, 'verify', '--verbose', '--min-sdk-version', '21', str(apk)], capture_output=True, text=True)
    text = out.stdout + out.stderr
    print(label)
    with zipfile.ZipFile(apk) as z:
        print('  META-INF:', [n for n in z.namelist() if n.startswith('META-INF/')])
    out21 = subprocess.run([apksigner, 'verify', '--verbose', '--min-sdk-version', '21', str(apk)], capture_output=True, text=True)
    print('  min-sdk 21:', [l.strip() for l in (out21.stdout + out21.stderr).splitlines() if 'Verified using v1' in l])
    for line in text.splitlines():
        if 'Verified using' in line:
            print(' ', line.strip())
    if out.returncode != 0:
        print(text); sys.exit(f'FAIL apksigner verify {label}')
    for v in ('v1', 'v2', 'v3'):
        if not re.search(rf'Verified using {v} scheme.*: true', text):
            sys.exit(f'FAIL {label} is not {v} signed')

for target in targets:
    path = Path(target)
    if path.suffix == '.apks':
        with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(path) as z:
            names = [n for n in z.namelist() if n.endswith('.apk')]
            if not names:
                sys.exit(f'FAIL {target} contains no APK splits')
            for name in names:
                extracted = Path(tmp) / Path(name).name
                extracted.write_bytes(z.read(name))
                check(extracted, f'{target}:{name}')
    else:
        check(path, target)
print('signing v1+v2+v3 OK')
