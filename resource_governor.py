"""Low-rate local telemetry and request-boundary resource policy.

No model loader, task authority or process killer lives here. Recommendations
take effect only through an idle owned inference lane; they cannot widen grants.
"""
from __future__ import annotations
import copy, json, math, pathlib, subprocess, threading, time

DEFAULT_PROFILES={
    'interactive':{'num_gpu':0,'num_thread':6,'num_ctx':4096,'chat_num_predict':384,'timeout':180},
    'deep':{'num_gpu':55,'num_thread':6,'num_ctx':20480,'num_predict':2048,'timeout':600},
    'background':{'num_gpu':40,'num_thread':4,'num_ctx':20480,'num_predict':2048,'timeout':600},
    'recovery':{'num_gpu':40,'num_thread':4,'num_ctx':20480,'num_predict':2048,'timeout':600},
}
BUDGET_KEYS=frozenset({'cold_vram_mib','cold_ram_mib'})

def host_memory(path,*,now=None,max_age=15):
    """Read the native owner's bounded telemetry; never launch a Windows tool."""
    if path is None:return {'status':'NOT_CONFIGURED'}
    try:
        source=pathlib.Path(path)
        if source.stat().st_size>4096:return {'status':'INVALID'}
        row=json.loads(source.read_text())
        keys=('physical_total_mib','physical_available_mib','commit_limit_mib','commit_available_mib','sampled_epoch')
        if any(type(row.get(key)) not in (int,float) or not math.isfinite(row[key]) or row[key]<0 for key in keys):
            return {'status':'INVALID'}
        age=(time.time() if now is None else now)-row['sampled_epoch']
        return {**{key:row[key] for key in keys},'age_seconds':age,
                'status':'FRESH' if -2<=age<=max_age else 'STALE'}
    except (OSError,ValueError,TypeError):return {'status':'UNAVAILABLE'}

def local_resources(host_memory_path=None):
    memory={}
    for line in pathlib.Path('/proc/meminfo').read_text().splitlines():
        fields=line.split()
        if fields[0].rstrip(':') in {'MemTotal','MemAvailable','SwapTotal','SwapFree'}:
            memory[fields[0].rstrip(':')+'_mib']=int(fields[1])/1024
    gpu=None
    try:
        result=subprocess.run(['/usr/lib/wsl/lib/nvidia-smi','--query-gpu=memory.used,memory.free,temperature.gpu,utilization.gpu',
                               '--format=csv,noheader,nounits'],capture_output=True,text=True,timeout=3)
        if result.returncode==0:
            gpu=dict(zip(('used_mib','free_mib','temperature_c','utilization_percent'),map(float,result.stdout.splitlines()[0].split(','))))
    except (OSError,ValueError,IndexError,subprocess.TimeoutExpired):pass
    return {'at':time.time(),'wsl':memory,'gpu':gpu,'host':host_memory(host_memory_path)}

class ResourceGovernor:
    def __init__(self,profiles=None,*,sample=None,clock=time.monotonic,interval=5,cooldown=60,host_memory_path=None,interactive_cold_ram_mib=6144):
        self.profiles=copy.deepcopy(profiles or DEFAULT_PROFILES)
        if not set(DEFAULT_PROFILES)<=set(self.profiles):raise ValueError('Four resource profiles are required')
        defaults={'interactive':{'cold_vram_mib':2048,'cold_ram_mib':interactive_cold_ram_mib},
                  'deep':{'cold_vram_mib':19000,'cold_ram_mib':1536},
                  'background':{'cold_vram_mib':14500,'cold_ram_mib':1536},
                  'recovery':{'cold_vram_mib':14500,'cold_ram_mib':1536}}
        self.budgets={}
        for name,settings in self.profiles.items():
            self.budgets[name]={key:settings.pop(key,defaults[name][key]) for key in BUDGET_KEYS}
            if any(type(value) not in (int,float) or not math.isfinite(value) or value<0 for value in self.budgets[name].values()):
                raise ValueError('Cold RAM/VRAM budgets require finite nonnegative MiB')
        self.sample=sample or (lambda:local_resources(host_memory_path));self.clock=clock;self.interval=float(interval);self.cooldown=float(cooldown)
        if self.interval<1 or self.cooldown<0:raise ValueError('Bounded resource telemetry interval required')
        self.lock=threading.RLock();self._last_at=None;self._last=None
        self.mode='normal';self.deep_profile='deep';self._changed_at=None;self._failures=0
        self.interactive_cold_ram_mib=self.budgets['interactive']['cold_ram_mib']
        self._interactive_gpu=None;self._interactive_changed_at=None;self._interactive_failures=0
        self._interactive_failure_at=None

    def snapshot(self,*,force=False):
        with self.lock:
            now=self.clock()
            if force or self._last is None or now-self._last_at>=self.interval:
                self._last=self.sample();self._last_at=now
            return copy.deepcopy(self._last)

    def set_mode(self,mode):
        if mode not in {'normal','background','gaming','recovery'}:raise ValueError('Unknown resource mode')
        with self.lock:self.mode=mode

    def record_failure(self,lane='deep'):
        with self.lock:
            if lane=='interactive':
                self._interactive_failures+=1
                placement=self._interactive_gpu if self._interactive_gpu is not None else self.profiles['interactive']['num_gpu']
                # A slow/failed CPU fallback is not new evidence against GPU.
                if placement>0:self._interactive_failure_at=self.clock()
            else:self._failures+=1

    def select(self,lane,*,loaded=False,active=False):
        if lane not in {'interactive','deep'}:raise ValueError('Unknown inference lane')
        with self.lock:
            sample=self.snapshot();now=self.clock();wsl=sample.get('wsl',{});host=sample.get('host',{})
            if host.get('status')=='FRESH' and (host['physical_available_mib']<1536 or host['commit_available_mib']<1024):
                return {'admitted':False,'reason':'Windows physical/commit headroom below 1536/1024 MiB','sample':sample}
            if wsl.get('MemAvailable_mib',0)<1536:
                return {'admitted':False,'reason':'System RAM headroom below 1536 MiB','sample':sample}
            if lane=='interactive':
                settings=copy.deepcopy(self.profiles['interactive']);configured=settings['num_gpu'];gpu=sample.get('gpu')
                actual=self._interactive_gpu if self._interactive_gpu is not None else configured
                desired=configured
                reason='Configured interactive placement'
                if configured>0:
                    headroom=512 if loaded and actual>0 else self.budgets['interactive']['cold_vram_mib']
                    # A failed request earns a bounded recovery interval, not a
                    # permanent CPU-only sentence for this owner-enabled lifetime.
                    failure_cooldown=(self._interactive_failure_at is not None and
                                      now-self._interactive_failure_at<self.cooldown)
                    if self.mode=='gaming' or failure_cooldown or gpu is None or gpu['temperature_c']>=80 or gpu['free_mib']<headroom:
                        desired=0;reason='CPU fallback at request boundary; GPU unavailable, reserved headroom low, gaming mode or recent interactive failure'
                    stable=self._interactive_changed_at is not None and now-self._interactive_changed_at<self.cooldown
                    if active:desired=actual
                    elif desired>0 and actual==0 and loaded and (stable or gpu['free_mib']<4096):
                        desired=0;reason='CPU placement retained during cooldown/headroom recovery'
                reload=loaded and actual!=desired
                if (not loaded or reload) and wsl.get('MemAvailable_mib',0)<self.interactive_cold_ram_mib:
                    return {'admitted':False,'reason':f'Cold interactive load needs {self.interactive_cold_ram_mib} MiB system RAM headroom','sample':sample}
                if desired!=self._interactive_gpu:self._interactive_changed_at=now
                self._interactive_gpu=desired;settings['num_gpu']=desired
                return {'admitted':True,'profile':'interactive-gpu' if desired>0 else 'interactive-cpu',
                        'settings':settings,'sample':sample,'requires_reload':reload,'reason':reason,
                        'resource_budget':copy.deepcopy(self.budgets['interactive'])}
            if not loaded and host.get('status') in {'UNAVAILABLE','INVALID','STALE'}:
                return {'admitted':False,'reason':'Configured Windows memory telemetry unavailable or stale before heavy load','sample':sample}
            gpu=sample.get('gpu')
            if gpu is None:return {'admitted':False,'reason':'GPU telemetry unavailable; CPU conversation remains available','sample':sample}
            if gpu['temperature_c']>=80 or gpu['free_mib']<512:
                return {'admitted':False,'reason':'GPU thermal/headroom stop boundary reached','sample':sample}
            requested='recovery' if self._failures or self.mode=='recovery' else 'background' if self.mode!='normal' else 'deep'
            # Cold budgets belong to the owner profile, separate from model
            # options. A different placement must be benchmarked by its owner.
            if not loaded and gpu['free_mib']<self.budgets['deep']['cold_vram_mib'] and requested=='deep':requested='background'
            if not loaded and gpu['free_mib']<self.budgets[requested]['cold_vram_mib']:
                return {'admitted':False,'reason':'Insufficient VRAM for configured '+requested+' profile','sample':sample}
            if not loaded and wsl.get('MemAvailable_mib',0)<self.budgets[requested]['cold_ram_mib']:
                return {'admitted':False,'reason':'Insufficient system RAM for configured '+requested+' profile','sample':sample}
            stable=self._changed_at is not None and now-self._changed_at<self.cooldown
            if active or loaded and stable:requested=self.deep_profile
            if loaded and requested=='deep' and self.deep_profile!='deep' and gpu['free_mib']<6144:
                requested=self.deep_profile  # Separate recovery threshold avoids reload thrash.
            changed=requested!=self.deep_profile
            if changed:
                self.deep_profile=requested;self._changed_at=now
            return {'admitted':True,'profile':requested,'settings':copy.deepcopy(self.profiles[requested]),
                    'sample':sample,'requires_reload':bool(loaded and changed),'mode':self.mode,
                    'resource_budget':copy.deepcopy(self.budgets[requested])}
