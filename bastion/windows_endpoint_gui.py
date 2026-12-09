"""Read-only Windows endpoint dashboard. No elevation or service mutations.

The status directory is private by default. The UI reports access unavailable
unless a separately qualified read-only projection policy permits access.
Never open protected audit or key directories, and never display raw events.
"""
import argparse
import os
from pathlib import Path
from queue import Empty,Queue
import sys
from threading import Thread
from datetime import datetime,timezone
from time import monotonic
from math import isfinite
from .windows_endpoint_observer import _SENSOR_KEYS
from .alert_categories import label as category_label
from .windows_endpoint_observer import observe
from .observation_continuity import ContinuityTracker
from .policy_watch import PolicyWatch,PolicyObservation
from .distribution_watch import DistributionWatch,DistributionObservation,load_distribution_watch
from .integrity_setup import configure_references
from .observation_workers import ObservationWorkers

_SERVICE={
    'running':'Running','stopped':'Stopped','not_installed':'Not installed',
    'start_pending':'Starting','stop_pending':'Stopping',
    'pause_pending':'Pausing','continue_pending':'Resuming','paused':'Paused',
    'changing':'Changing during observation','unavailable':'Unavailable',
}
_FRESH={
    'recent_unverified':'Recent snapshot — not authenticated',
    'historical':'Historical snapshot — service not running',
    'stale_or_clock_uncertain':'Stale snapshot or uncertain clock',
    'uncertain':'Observation uncertain',
    'not_observed':'No observation yet',
    'unavailable':'Status unavailable / access not granted',
}


def presentation(result):
    report=result.status
    fields={'service':_SERVICE.get(result.service.state,'Unavailable'),
            'freshness':_FRESH.get(result.freshness,'Observation uncertain'),
            'visibility':'Unavailable','priority':'Unavailable',
            'triage':'Unavailable','evidence':'Unavailable',
            'sequence':'—','observed':'—'}
    if report is not None:
        fields.update(visibility=report.visibility.replace('_',' ').title(),
                      priority=report.priority.replace('_',' ').title(),
                      triage=report.triage.replace('_',' ').title(),
                      evidence=report.evidence.replace('_',' ').title(),
                      sequence=str(report.sequence))
        if report.observed is not None:
            try:
                fields['observed']=datetime.fromtimestamp(report.observed,timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
            except (ValueError,OSError,OverflowError):
                fields['observed']='Invalid timestamp'
    fields['history_state']='History unavailable'
    fields['history_rows']=()
    if report is not None and report.history is not None:
        fields['history_state']=('Reported retained summaries (not independently authenticated)' if report.history else 'No retained alerts reported')
        fields['history_rows']=tuple((str(a.sequence),a.priority.replace('_',' ').title(),
            a.visibility.title(),a.triage.replace('_',' ').title(),category_label(a.categories)) for a in reversed(report.history))
    fields['sensor_states']=dict(report.sensors) if report is not None and report.sensors is not None else {}
    return fields


class Dashboard:
    def __init__(self,window,root,*,source=observe,auto_refresh=True,clock=monotonic,policy_watch=None,distribution_watch=None):
        import tkinter as tk
        from tkinter import ttk
        if not callable(source) or not callable(clock):
            raise ValueError('invalid dashboard observation source')
        if policy_watch is not None and type(policy_watch) is not PolicyWatch:
            raise ValueError('invalid policy watch')
        if distribution_watch is not None and type(distribution_watch) is not DistributionWatch:
            raise ValueError('invalid distribution watch')
        self.policy_watch,self.distribution_watch=policy_watch,distribution_watch
        self.window,self.root,self.source=window,root,source
        self.clock=clock
        self.auto=auto_refresh
        self.busy=False
        self.closed=False
        self.workers=ObservationWorkers()
        self.pending=set()
        self.service_available=False
        self.independent_available=False
        self.timer=None
        self.values={}
        self.sensor_values={}
        self.started_at=None
        self.last_tick=None
        self.expired=False
        self.continuity=ContinuityTracker()
        window.title('Bastion | Endpoint observation')
        window.minsize(820,790)
        frame=ttk.Frame(window,padding=24)
        frame.pack(fill='both',expand=True)
        ttk.Label(frame,text='BASTION / ENDPOINT',font=('TkDefaultFont',17,'bold')).pack(anchor='w')
        ttk.Label(frame,text='Read-only local observation • Experimental Windows preview').pack(anchor='w',pady=(3,16))
        fields=ttk.LabelFrame(frame,text='Service and last reported observation',padding=12)
        fields.pack(fill='both',expand=True)
        for row,(key,label) in enumerate((('service','Windows SCM state'),
                ('freshness','Snapshot confidence'),('visibility','Sensor visibility'),
                ('priority','Review priority'),('triage','Triage'),
                ('evidence','Reported evidence status'),('sequence','Reported sequence'),
                ('observed','Observation time'))):
            self.values[key]=tk.StringVar(value='—')
            ttk.Label(fields,text=label).grid(row=row,column=0,sticky='nw',pady=4,padx=(0,20))
            ttk.Label(fields,textvariable=self.values[key],wraplength=360).grid(row=row,column=1,sticky='nw',pady=4)
        fields.columnconfigure(1,weight=1)
        sensor_frame=ttk.LabelFrame(frame,text='Individual sensor states — last reported snapshot',padding=8)
        sensor_frame.pack(fill='x',pady=(8,0))
        labels=('Processes','Selected TCP','Host TCP','Authentication','Code integrity','Startup registry','Services','Scheduled tasks','Protected application files')
        for i,(key,label) in enumerate(zip(_SENSOR_KEYS,labels)):
            row,column=divmod(i,2)
            self.sensor_values[key]=tk.StringVar(value='Not reported')
            ttk.Label(sensor_frame,text=label).grid(row=row,column=column*2,sticky='w',padx=(0,8),pady=2)
            ttk.Label(sensor_frame,textvariable=self.sensor_values[key]).grid(row=row,column=column*2+1,sticky='w',padx=(0,18))
        ttk.Label(sensor_frame,text='Limited or cached observations are not continuous coverage.').grid(row=5,column=0,columnspan=4,sticky='w')
        history_frame=ttk.LabelFrame(frame,text='Recent retained alerts (maximum 20)',padding=8)
        history_frame.pack(fill='both',expand=True,pady=(12,0))
        self.history_state=tk.StringVar(value='History unavailable')
        ttk.Label(history_frame,textvariable=self.history_state,wraplength=680).pack(anchor='w')
        table_frame=ttk.Frame(history_frame)
        table_frame.pack(fill='both',expand=True)
        self.history=ttk.Treeview(table_frame,columns=('sequence','priority','visibility','triage','categories'),show='headings',height=6,selectmode='none')
        for key,title,width in (('sequence','Sequence',70),('priority','Priority',120),('visibility','Visibility',100),('triage','Triage',100),('categories','Categories',220)):
            self.history.heading(key,text=title)
            self.history.column(key,width=width,anchor='w')
        scroll=ttk.Scrollbar(table_frame,orient='vertical',command=self.history.yview)
        self.history.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right',fill='y')
        self.history.pack(side='left',fill='both',expand=True)
        integrity_frame=ttk.LabelFrame(frame,text='Independent integrity checks — explicit trusted references',padding=8)
        integrity_frame.pack(fill='x',pady=(8,0))
        self.integrity_values={}
        for i,(key,watch,label) in enumerate((('policy',policy_watch,'Policy bytes'),('distribution',distribution_watch,'Installed distribution'))):
            self.integrity_values[key]=tk.StringVar(value='Not configured' if watch is None else 'Not observed')
            ttk.Label(integrity_frame,text=label).grid(row=i,column=0,sticky='w',padx=(0,16))
            ttk.Label(integrity_frame,textvariable=self.integrity_values[key],wraplength=500).grid(row=i,column=1,sticky='w')
        self.config_button=ttk.Button(integrity_frame,text='Configure trusted references',command=self.configure_integrity)
        self.config_button.grid(row=2,column=0,columnspan=2,sticky='w',pady=(5,0))
        if policy_watch is not None and distribution_watch is not None:
            self.config_button.configure(state='disabled')
        self.continuity_text=tk.StringVar(value='Continuity not observed in this session.')
        ttk.Label(frame,textvariable=self.continuity_text,wraplength=620).pack(anchor='w',pady=(8,0))
        self.message=tk.StringVar(value='Read-only access; no keys or audit records opened.')
        ttk.Label(frame,textvariable=self.message,wraplength=620).pack(anchor='w',pady=(12,6))
        ttk.Label(frame,text='A running service or recent status does not prove protection. Status is not signed evidence.',wraplength=620).pack(anchor='w')
        self.button=ttk.Button(frame,text='Refresh observation',command=self.refresh)
        self.button.pack(anchor='e',pady=(12,0))
        window.protocol('WM_DELETE_WINDOW',self.close)
        if self.auto:
            self.refresh()

    @staticmethod
    def _service_read(source,root):
        try:
            observation=source(root)
            return observation,presentation(observation)
        except Exception:
            return None

    @staticmethod
    def _integrity_read(watch,expected,allowed):
        try:
            state=watch.poll()
            if (type(state) is not expected or state.current not in allowed
                    or (state.last_fault is not None and state.last_fault not in allowed[1:])):
                raise ValueError('invalid integrity observation')
            return state.current.title()+'; last fault: '+(state.last_fault or 'none')
        except Exception:
            return 'Unavailable'

    @staticmethod
    def _worker(source,root,results,policy_watch=None,distribution_watch=None):
        # Compatibility helper for synchronous diagnostics, not the UI scheduler.
        observation,fields=Dashboard._service_read(source,root) or (None,None)
        independent={}
        for key,watch,expected,allowed in (
                ('policy',policy_watch,PolicyObservation,('matched','changed','missing','unavailable')),
                ('distribution',distribution_watch,DistributionObservation,('matched','changed','unavailable'))):
            if watch is not None:
                independent[key]=Dashboard._integrity_read(watch,expected,allowed)
        results.put_nowait((observation,fields,independent))

    def _deadline(self):
        try:
            now=self.clock()
            if (type(now) not in (int,float) or not isfinite(now)
                    or now<self.last_tick):
                return True
            self.last_tick=now
            return now-self.started_at>=(10 if self.policy_watch is not None or self.distribution_watch is not None else 5)
        except Exception:
            return True

    def _record_continuity(self,observation):
        try:
            now=self.clock()
        except Exception:
            now=None
        state=self.continuity.update(observation,now)
        last=(state.last_interruption or 'none').replace('_',' ')
        current=state.current.replace('_',' ')
        self.continuity_text.set(f'Session continuity: {current}; last interruption: {last}; transitions: {state.interruptions}. Not continuous coverage.')

    def _clear_observation(self):
        for value in (*self.values.values(),*self.sensor_values.values()):
            value.set('Unavailable')
        for key,watch in (('policy',self.policy_watch),('distribution',self.distribution_watch)):
            self.integrity_values[key].set('Not configured' if watch is None else 'Unavailable')
        self.history.delete(*self.history.get_children())
        self.history_state.set('History unavailable')

    def refresh(self):
        if self.closed or self.busy:
            return
        if self.timer is not None:
            self.window.after_cancel(self.timer)
            self.timer=None
        self.busy=True
        try:
            self.started_at=self.clock()
            if (type(self.started_at) not in (int,float) or not isfinite(self.started_at)
                    or self.started_at<0):
                raise ValueError('invalid observation clock')
            self.last_tick=self.started_at
        except Exception:
            self.busy=False
            self._clear_observation()
            self._record_continuity(None)
            self.message.set('Observation clock unavailable.')
            if self.auto:
                self.timer=self.window.after(5000,self.refresh)
            return
        self.expired=False
        self._clear_observation()
        self.button.configure(state='disabled')
        self.config_button.configure(state='disabled')
        self.message.set('Reading service state and permitted status projection...')
        self.pending=set()
        self.service_available=False
        self.independent_available=False
        specs=[('service',Dashboard._service_read,(self.source,self.root),5)]
        for key,watch,expected,allowed,timeout in (
                ('policy',self.policy_watch,PolicyObservation,('matched','changed','missing','unavailable'),5),
                ('distribution',self.distribution_watch,DistributionObservation,('matched','changed','unavailable'),10)):
            if watch is not None:
                specs.append((key,Dashboard._integrity_read,(watch,expected,allowed),timeout))
        for key,fn,args,timeout in specs:
            if self.workers.start(key,fn,args,self.started_at,timeout):
                self.pending.add(key)
            elif key=='service':
                self._record_continuity(None)
        self.timer=self.window.after(100,self._poll)

    def _apply_service(self,result):
        observation,fields=result if result is not None else (None,None)
        self._record_continuity(observation)
        self.service_available=fields is not None
        for key,value in self.values.items():
            value.set(fields.get(key,'Unavailable') if fields else 'Unavailable')
        for key,value in self.sensor_values.items():
            state=fields['sensor_states'].get(key,'not_reported') if fields else 'unavailable'
            value.set(state.replace('_',' ').title())
        self.history.delete(*self.history.get_children())
        self.history_state.set(fields['history_state'] if fields else 'History unavailable')
        if fields:
            for entry in fields['history_rows']:
                self.history.insert('','end',values=entry)

    def _poll(self):
        self.timer=None
        if self.closed:
            return
        try:
            now=self.clock()
            if (type(now) not in (int,float) or not isfinite(now) or now<self.last_tick):
                raise ValueError('invalid observation clock')
            self.last_tick=now
        except Exception:
            for key in self.pending:
                self.workers.expire(key)
            self.pending.clear()
            self._clear_observation()
            self._record_continuity(None)
            self.service_available=self.independent_available=False
        for key in tuple(self.pending):
            status,result=self.workers.poll(key,now)
            if status=='pending':
                continue
            self.pending.remove(key)
            if key=='service':
                self._apply_service(result if status=='ready' else None)
            else:
                self.integrity_values[key].set(result if status=='ready' else 'Unavailable')
                if status=='ready' and result!='Unavailable':
                    self.independent_available=True
        if self.pending:
            self.message.set('Partial observations shown; other independent checks pending.')
            self.timer=self.window.after(100,self._poll)
            return
        self.message.set('Observation cycle complete; individual sources may be unavailable; read-only.'
            if self.service_available else ('Service observation unavailable; independent integrity results shown separately.'
            if self.independent_available else 'Observation unavailable.'))
        self.busy=False
        self.button.configure(state='normal')
        self._enable_configuration()
        if self.auto:
            self.timer=self.window.after(5000,self.refresh)

    def _enable_configuration(self):
        self.config_button.configure(state='disabled' if self.busy or
            (self.policy_watch is not None and self.distribution_watch is not None)
            else 'normal')

    def configure_integrity(self):
        if self.closed or self.busy or (self.policy_watch is not None and self.distribution_watch is not None):
            return
        if self.timer is not None:
            self.window.after_cancel(self.timer)
            self.timer=None
        self.busy=True
        self.button.configure(state='disabled')
        self.config_button.configure(state='disabled')
        try:
            selected=ReferenceDialog(self.window,self.policy_watch,self.distribution_watch).run()
            if selected is not None and not self.closed:
                old_policy,old_distribution=self.policy_watch,self.distribution_watch
                self.policy_watch,self.distribution_watch=selected
                if old_policy is None and self.policy_watch is not None:
                    self.integrity_values['policy'].set('Not observed')
                if old_distribution is None and self.distribution_watch is not None:
                    self.integrity_values['distribution'].set('Not observed')
                self.message.set('References configured for this session; refresh to check. No local files changed.')
        except Exception:
            if not self.closed:
                self.message.set('Reference setup refused or unavailable; existing configuration retained.')
        finally:
            self.busy=False
            if not self.closed:
                self.button.configure(state='normal')
                self._enable_configuration()
                if self.auto:
                    self.timer=self.window.after(5000,self.refresh)

    def close(self):
        self.closed=True
        for key in self.pending:
            self.workers.expire(key)
        self.pending.clear()
        if self.timer is not None:
            self.window.after_cancel(self.timer)
            self.timer=None
        self.window.destroy()



class ReferenceDialog:
    """Session-only modal setup; bounded worker does not hold Tk objects."""
    def __init__(self,parent,policy,distribution):
        import tkinter as tk
        from tkinter import ttk
        self.parent=parent
        self.policy,self.distribution=policy,distribution
        self.window=tk.Toplevel(parent)
        self.window.title('Bastion | Independent integrity references')
        self.window.transient(parent)
        self.window.protocol('WM_DELETE_WINDOW',self.close)
        self.result=None
        self.closed=False
        self.timer=None
        self.started=None
        self.queue=Queue(maxsize=1)
        frame=ttk.Frame(self.window,padding=16)
        frame.pack(fill='both',expand=True)
        ttk.Label(frame,text='Use SHA-256 references obtained independently from a trusted source. Never generate a reference from a suspect installation.',wraplength=570).grid(row=0,column=0,columnspan=2,sticky='w',pady=(0,12))
        self.entries=[]
        for i,label in enumerate(('Policy file (absolute path)','Policy SHA-256','Distribution directory (absolute path)','Manifest file (absolute path)','Manifest SHA-256')):
            ttk.Label(frame,text=label).grid(row=i+1,column=0,sticky='w',padx=(0,10),pady=4)
            entry=ttk.Entry(frame,width=68)
            entry.grid(row=i+1,column=1,sticky='ew',pady=4)
            if (i<2 and policy is not None) or (i>=2 and distribution is not None):
                entry.configure(state='disabled')
            self.entries.append(entry)
        frame.columnconfigure(1,weight=1)
        self.message=tk.StringVar(value='Existing references are locked for this session. Blank groups remain unchanged.')
        ttk.Label(frame,textvariable=self.message,wraplength=570).grid(row=6,column=0,columnspan=2,sticky='w',pady=8)
        self.apply=ttk.Button(frame,text='Use supplied references',command=self.submit)
        self.apply.grid(row=7,column=1,sticky='e')
        ttk.Button(frame,text='Cancel',command=self.close).grid(row=7,column=0,sticky='w')

    @staticmethod
    def _load(values,policy,distribution,queue):
        try:
            result=configure_references(values,policy_watch=policy,distribution_watch=distribution)
        except Exception:
            result=None
        queue.put_nowait(result)

    def submit(self):
        if self.closed or self.started is not None:
            return
        values=tuple(entry.get() for entry in self.entries)
        self.started=monotonic()
        self.apply.configure(state='disabled')
        self.message.set('Checking supplied references...')
        try:
            Thread(target=ReferenceDialog._load,args=(values,self.policy,self.distribution,self.queue),daemon=True).start()
        except Exception:
            self.started=None
            self.apply.configure(state='normal')
            self.message.set('Setup worker unavailable.')
            return
        self.timer=self.window.after(100,self.poll)

    def poll(self):
        self.timer=None
        if self.closed:
            return
        if monotonic()-self.started>=10:
            self.message.set('Setup timed out. Cancel and check trusted paths; no references adopted.')
            return
        try:
            result=self.queue.get_nowait()
        except Empty:
            self.timer=self.window.after(100,self.poll)
            return
        if result is None:
            self.message.set('Invalid or unavailable reference. Check paths and independent SHA-256 digests.')
            self.started=None
            self.apply.configure(state='normal')
            return
        self.result=result
        self.close()

    def close(self):
        self.closed=True
        if self.timer is not None:
            self.window.after_cancel(self.timer)
            self.timer=None
        self.window.destroy()

    def run(self):
        self.window.grab_set()
        self.parent.wait_window(self.window)
        return self.result


def main(argv=None):
    parser=argparse.ArgumentParser(description='Bastion read-only endpoint dashboard')
    parser.add_argument('--policy-path',type=Path)
    parser.add_argument('--policy-sha256')
    parser.add_argument('--distribution-root',type=Path)
    parser.add_argument('--manifest-path',type=Path)
    parser.add_argument('--manifest-sha256')
    args=parser.parse_args(argv)
    if sys.platform!='win32':
        return 2
    try:
        import tkinter as tk
        root=Path(os.environ['ProgramData']).resolve(strict=True)/'BastionEndpoint'/'data'/'status'
        if (args.policy_path is None)!=(args.policy_sha256 is None):
            raise ValueError('policy reference requires path and independently obtained digest')
        refs=(args.distribution_root,args.manifest_path,args.manifest_sha256)
        if any(x is not None for x in refs) and not all(x is not None for x in refs):
            raise ValueError('distribution reference requires root, manifest and independent digest')
        policy=PolicyWatch(args.policy_path,args.policy_sha256) if args.policy_path is not None else None
        distribution=load_distribution_watch(*refs) if all(x is not None for x in refs) else None
        window=tk.Tk()
        Dashboard(window,root,policy_watch=policy,distribution_watch=distribution)
        window.mainloop()
        return 0
    except Exception:
        print('Bastion endpoint dashboard unavailable.',file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())
