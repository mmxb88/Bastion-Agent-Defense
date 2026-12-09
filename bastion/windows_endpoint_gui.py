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
        self.results=Queue(maxsize=1)
        self.timer=None
        self.values={}
        self.sensor_values={}
        self.started_at=None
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
    def _worker(source,root,results,policy_watch=None,distribution_watch=None):
        # The worker owns no Tk objects or bound dashboard method. A blocked
        # observation cannot retain a destroyed window through its target.
        try:
            observation=source(root)
            result=(observation,presentation(observation),{})
        except Exception:
            result=None
        if result is not None:
            for key,watch,expected in (('policy',policy_watch,PolicyObservation),('distribution',distribution_watch,DistributionObservation)):
                if watch is not None:
                    try:
                        state=watch.poll()
                        if type(state) is not expected:
                            raise ValueError('invalid integrity observation')
                        result[2][key]=state.current.title()+'; last fault: '+(state.last_fault or 'none')
                    except Exception:
                        result[2][key]='Unavailable'
        results.put_nowait(result)

    def _deadline(self):
        try:
            now=self.clock()
            return (type(now) not in (int,float) or not isfinite(now)
                    or now<self.started_at or now-self.started_at>=(10 if self.policy_watch is not None or self.distribution_watch is not None else 5))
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
        except Exception:
            self.busy=False
            self._clear_observation()
            self._record_continuity(None)
            self.message.set('Observation clock unavailable.')
            if self.auto:
                self.timer=self.window.after(5000,self.refresh)
            return
        self.expired=False
        self.button.configure(state='disabled')
        self.message.set('Reading service state and permitted status projection...')
        try:
            Thread(target=Dashboard._worker,args=(self.source,self.root,self.results,self.policy_watch,self.distribution_watch),daemon=True).start()
        except Exception:
            self.busy=False
            self._clear_observation()
            self.button.configure(state='normal')
            self._record_continuity(None)
            self.message.set('Observation worker unavailable.')
            if self.auto:
                self.timer=self.window.after(5000,self.refresh)
            return
        self.timer=self.window.after(100,self._poll)

    def _poll(self):
        self.timer=None
        if self.closed:
            return
        try:
            result=self.results.get_nowait()
        except Empty:
            if not self.expired and self._deadline():
                self.expired=True
                self._clear_observation()
                self._record_continuity(None)
                self.message.set('Observation timed out; awaiting worker completion.')
            self.timer=self.window.after(100,self._poll)
            return
        if self.expired or self._deadline():
            result=None
        if not self.expired:
            self._record_continuity(result[0] if result else None)
        independent=result[2] if result else {}
        for key,watch in (('policy',self.policy_watch),('distribution',self.distribution_watch)):
            self.integrity_values[key].set(independent.get(key,'Unavailable') if watch is not None else 'Not configured')
        result=result[1] if result else None
        for key,value in self.values.items():
            value.set(result.get(key,'Unavailable') if result else 'Unavailable')
        for key,value in self.sensor_values.items():
            state=result['sensor_states'].get(key,'not_reported') if result else 'unavailable'
            value.set(state.replace('_',' ').title())
        self.history.delete(*self.history.get_children())
        self.history_state.set(result['history_state'] if result else 'History unavailable')
        if result:
            for entry in result['history_rows']:
                self.history.insert('','end',values=entry)
        self.message.set('Observation complete; read-only.' if result else 'Observation unavailable.')
        self.busy=False
        self.button.configure(state='normal')
        if self.auto:
            self.timer=self.window.after(5000,self.refresh)

    def close(self):
        self.closed=True
        if self.timer is not None:
            self.window.after_cancel(self.timer)
            self.timer=None
        self.window.destroy()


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
