import unittest
from bastion.windows_install_plan import InstallPlan,SERVICE

SID='S-1-5-80-1-2-3-4-5'


class WindowsInstallPlanTests(unittest.TestCase):
    def test_provision_and_runtime_commands_are_distinct(self):
        p=InstallPlan(r'C:\ProgramData\BastionEndpoint',r'C:\Program Files\Python312\python.exe',SID)
        self.assertIn(' provision ',p.image('provision'))
        self.assertIn(' run ',p.image('run'))
        self.assertIn('"C:\\Program Files\\Python312\\python.exe"',p.image('run'))
        self.assertEqual(p.register()[4:6],('start=','demand'))
        self.assertEqual(p.register()[-1],'NT SERVICE\\'+SERVICE)
        self.assertEqual(p.activate()[-2:],('start=','demand'))
        self.assertEqual(p.automatic(),('config',SERVICE,'start=','auto'))

    def test_reject_unsafe_paths(self):
        for root in ('relative',r'C:\foo\..\bar',r'\\server\share\folder',r'C:\folder%TEMP%',r'C:\bad"name'):
            with self.subTest(root=root),self.assertRaises(ValueError):
                InstallPlan(root,r'C:\Python\python.exe',SID)

    def test_reject_identity_or_name_changes(self):
        for sid,name in (('S-1-5-18',SERVICE),(SID,'OtherService')):
            with self.assertRaises(ValueError):
                InstallPlan(r'C:\ProgramData\BastionEndpoint',r'C:\Python\python.exe',sid,name)

    def test_never_constructs_shell_or_reset_action(self):
        p=InstallPlan(r'C:\ProgramData\BastionEndpoint',r'C:\Python\python.exe',SID)
        with self.assertRaises(ValueError):
            p.image('reset')
        self.assertEqual(p.remove(),('delete',SERVICE))

    def test_planned_service_projection_only_changes_authorized_fields(self):
        from bastion.windows_service_review import _planned_values
        for auto in (False,True):
            p=InstallPlan(r'C:\ProgramData\BastionEndpoint',r'C:\Python\python.exe',SID,
                          code_pin='a'*64,auto_start=auto)
            before=[(4,3),(4,16),(2,p.image('provision')),(1,'NT SERVICE\\'+SERVICE),None]
            expected=[(4,2 if auto else 3),(4,16),(2,p.image('run')),before[3],None]
            self.assertEqual(_planned_values(before,p),expected)
            self.assertEqual(p.activate()[-1],'auto' if auto else 'demand')
            self.assertEqual('--installed-auto-start' in p.image('provision'),auto)
            self.assertEqual('--installed-auto-start' in p.image('run'),auto)
            self.assertEqual(before[0],(4,3))

    def test_planned_projection_rejects_unexpected_provisioning(self):
        from bastion.windows_service_review import _planned_values
        p=InstallPlan(r'C:\ProgramData\BastionEndpoint',r'C:\Python\python.exe',SID,
                      code_pin='a'*64,auto_start=True)
        before=[(4,3),(4,16),(2,p.image('provision')),(1,'NT SERVICE\\'+SERVICE),None]
        for index,value in ((0,(4,4)),(1,(4,32)),(2,(2,'unexpected')),
                            (3,(1,'LocalSystem')),(4,(4,1))):
            changed=list(before)
            changed[index]=value
            with self.assertRaises(ValueError):
                _planned_values(changed,p)
