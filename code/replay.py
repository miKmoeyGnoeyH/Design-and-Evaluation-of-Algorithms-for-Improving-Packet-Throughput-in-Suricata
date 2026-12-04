"""Replay the archived 288 pairs in recorded order. Linux, Python 3.11+."""
import argparse,csv,hashlib,json,os,re,shutil,subprocess,time
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__)
for key in ('stock','combined','pcaps','timer','hs','output','rules512','rules22361'):p.add_argument('--'+key,type=Path,required=True)
p.add_argument('--cache', type=Path, help='existing warm Hyperscan cache directory')
p.add_argument('--measurements', type=Path, default=Path(__file__).resolve().parent.parent / 'measurements')
a=p.parse_args();root=a.measurements.resolve()
for key, value in vars(a).items():
 if value is not None: setattr(a, key, value.resolve())
a.output.mkdir(parents=True,exist_ok=False);cache=a.cache or a.output/'cache';cache.mkdir(parents=True,exist_ok=True);sink=a.output/'output';sink.mkdir()
def digest(file):
 with file.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
conditions=list(csv.DictReader((root/'conditions.tsv').open(),delimiter='\t'))
rules={'512':a.rules512,'22361':a.rules22361}
for c in conditions:
 assert digest(a.pcaps/c['file'])==c['pcap_sha256'] and digest(rules[c['rules']])==c['rules_sha256']
env={k:v for k,v in os.environ.items() if not k.startswith(('EXP_','SURI_','LAB_'))}
env.update(LC_ALL='C',LD_LIBRARY_PATH=str(a.hs.parent),LD_PRELOAD=str(a.timer))
for i,row in enumerate(csv.DictReader((root/'pairs.tsv').open(),delimiter='\t')):
 for which in [row['first'],'stock' if row['first']=='combined' else 'combined']:
  cmd=['taskset','-c','6-11',str(getattr(a,which)),'-c',root/'benchmark.yaml','-S',rules[row['rules']],'-r',a.pcaps/row['file'],'-l',sink,'-k','none','--runmode','autofp','--set','mpm-algo=hs','--set','spm-algo=bm','--set','detect.sgh-mpm-context=full','--set','detect.sgh-mpm-caching=yes','--set','detect.sgh-mpm-caching-path='+str(cache),'--set','max-pending-packets=1024']
  if row['phase']=='archivenet8':cmd+=['--set','vars.address-groups.HOME_NET=[10.0.0.0/24]']
  dest=a.output/f'{i+1:03d}-{which}';dest.mkdir();tic=time.monotonic()
  with (dest/'console').open('wb') as fp:subprocess.run(cmd,env=env,stdout=fp,stderr=subprocess.STDOUT,check=True)
  wall=time.monotonic()-tic
  for f in sink.iterdir():shutil.move(f,dest/f.name)
  start,end=map(int,re.search(r'EVE_INTERVAL (\d+) (\d+)',(dest/'console').read_text()).groups())
  total=int(re.search(r'read 1 file, (\d+) packets',(dest/'suricata.log').read_text())[1]);assert total==int(row['packets']) and 0<start<end
  seconds=(end-start)/1e9;(dest/'result.json').write_text(json.dumps(dict(file=row['file'],rules=row['rules'],arm=which,round=row['round'],pps=total/seconds,replay_s=seconds,wall_s=wall,cmd=list(map(str,cmd)))))
