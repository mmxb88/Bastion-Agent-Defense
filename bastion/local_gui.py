"""Offline desktop front end; all enforcement and storage remain in existing APIs."""
import argparse
import json
from pathlib import Path
import sys
from .credential_vault import validate_password
from .local_admin import administer
from .local_tokens import token_operation
from .local_service import verify_state

ACTORS=('allowed','contained')
OPERATIONS=('verify','status','contain','release','token-status','token-renew','token-revoke')
MUTATIONS=frozenset(('contain','release','token-renew','token-revoke'))


def execute(root,password,operation,actor='',value='',*,external_witness=None):
    validate_password(password)
    if operation not in OPERATIONS:
        raise ValueError('unsupported operation')
    if operation=='verify':
        return verify_state(root,password=password,external_witness=external_witness)
    if actor not in ACTORS:
        raise ValueError('select actor explicitly')
    if operation in ('contain','release'):
        if not isinstance(value,str) or not value.isascii() or not value.isdecimal() or len(value)>16:
            raise ValueError('invalid numeric argument')
        n=int(value)
        if operation=='contain' and not 1<=n<=300: raise ValueError('TTL outside bounds')
        if operation=='release' and not 1<=n<2**53: raise ValueError('revision outside bounds')
        return administer(root,password,operation,actor,external_witness=external_witness,
                          **({'ttl':n} if operation=='contain' else {'revision':n}))
    if operation=='status':
        return administer(root,password,operation,actor,external_witness=external_witness)
    return token_operation(root,password,operation,actor,external_witness=external_witness)


class Dashboard:
    def __init__(self,window,root,external_witness=None):
        import tkinter as tk
        from tkinter import ttk,simpledialog,messagebox
        self.window,self.root,self.external=window,root,external_witness
        self.ask=lambda: simpledialog.askstring('Bastion','Vault passphrase:',show='*',parent=window)
        self.confirm=lambda description: messagebox.askyesno('Confirm offline change',description,default='no',parent=window)
        self.actor=tk.StringVar(value='')
        self.value=tk.StringVar(value='')
        self.report=tk.StringVar(value='Select an action. Stop the service before using this panel.')
        self.busy=False
        window.title('Bastion | Offline administration')
        window.minsize(620,390)
        frame=ttk.Frame(window,padding=18)
        frame.pack(fill='both',expand=True)
        ttk.Label(frame,text='BASTION  /  LOCAL ADMINISTRATION',font=('TkDefaultFont',15,'bold')).pack(anchor='w')
        ttk.Label(frame,text='Experimental • Linux • No network administration').pack(anchor='w',pady=(2,12))
        ttk.Label(frame,text='State: '+str(root),wraplength=570).pack(anchor='w')
        ttk.Label(frame,text='External witness: '+(str(external_witness) if external_witness else 'Not selected'),wraplength=570).pack(anchor='w',pady=(0,12))
        fields=ttk.Frame(frame)
        fields.pack(fill='x')
        ttk.Label(fields,text='Actor').grid(row=0,column=0,sticky='w')
        ttk.Combobox(fields,textvariable=self.actor,values=ACTORS,state='readonly',width=18).grid(row=0,column=1,padx=8)
        ttk.Label(fields,text='TTL (seconds) or exact revision').grid(row=1,column=0,sticky='w',pady=8)
        ttk.Entry(fields,textvariable=self.value,width=20).grid(row=1,column=1,padx=8)
        buttons=ttk.Frame(frame)
        buttons.pack(fill='x',pady=8)
        self.buttons={}
        for i,(op,label) in enumerate(zip(OPERATIONS,('Verify evidence','Containment status','Contain','Release','Token status','Renew token','Revoke token'))):
            button=ttk.Button(buttons,text=label,command=lambda op=op:self.run(op))
            button.grid(row=i//3,column=i%3,sticky='ew',padx=3,pady=3)
            self.buttons[op]=button
        for i in range(3): buttons.columnconfigure(i,weight=1)
        ttk.Separator(frame).pack(fill='x',pady=10)
        ttk.Label(frame,text='Result (no secrets)',font=('TkDefaultFont',11,'bold')).pack(anchor='w')
        ttk.Label(frame,textvariable=self.report,wraplength=570,justify='left').pack(anchor='w',pady=6)
        window.protocol('WM_DELETE_WINDOW',self.close)

    def close(self):
        if not self.busy: self.window.destroy()

    def run(self,operation):
        if self.busy or operation not in OPERATIONS: return
        actor,value=self.actor.get(),self.value.get()
        self.busy=True
        for button in self.buttons.values(): button.configure(state='disabled')
        secret=None
        try:
            if operation!='verify' and actor not in ACTORS:
                self.report.set('Select an actor first.')
                return
            if operation in MUTATIONS:
                description=operation+' for '+actor
                if operation in ('contain','release'): description+='; value: '+value[:32]
                if not self.confirm(description+'? The service must be stopped.'):
                    self.report.set('Cancelled. No change requested.')
                    return
            secret=self.ask()
            if secret is None:
                self.report.set('Cancelled. No change requested.')
                return
            self.report.set('Checking authenticated local state...')
            self.window.update_idletasks()
            result=execute(self.root,secret.encode('utf-8'),operation,actor,value,external_witness=self.external)
            # Only known result fields; never render arbitrary exceptions or credentials.
            allowed={'verified','records','checkpoint','restored','scope','operation','actor','status','revision','expires','audit_records','active','changed'}
            self.report.set(json.dumps({k:v for k,v in result.items() if k in allowed},ensure_ascii=True,sort_keys=True,indent=2))
        except Exception:
            self.report.set('Refused or uncertain. Check the vault, service lock and evidence. Do not retry an uncertain mutation blindly.')
        finally:
            secret=None
            self.busy=False
            for button in self.buttons.values(): button.configure(state='normal')


def main(argv=None):
    p=argparse.ArgumentParser(description='Bastion offline Linux desktop administration')
    p.add_argument('state',type=Path)
    p.add_argument('--external-witness',type=Path)
    args=p.parse_args(argv)
    if sys.platform!='linux':
        print('Linux desktop required',file=sys.stderr)
        return 2
    try:
        import tkinter as tk
        window=tk.Tk()
        Dashboard(window,args.state.absolute(),args.external_witness)
        window.mainloop()
    except Exception:
        print('Bastion desktop unavailable; check Tk and display',file=sys.stderr)
        return 2
    return 0


if __name__=='__main__':
    raise SystemExit(main())
