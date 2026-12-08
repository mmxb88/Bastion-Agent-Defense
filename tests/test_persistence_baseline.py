import json
import unittest
from bastion.persistence_baseline import PersistenceBaseline


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.key=b'a'*32
        self.ref=PersistenceBaseline(self.key,'lab-installation')
        self.rows={'startup':{(256,'Run','private-startup'):b'a'*32},
                   'services':{'private-service':b'b'*32},
                   'tasks':{'a'*64:b'c'*32}}
        self.raw=self.ref.create(self.rows)

    def test_reopen_and_compare(self):
        other=PersistenceBaseline(self.key,'lab-installation')
        self.assertEqual(other.compare(self.raw,self.rows).changed,())
        self.rows['services']['private-service']=b'd'*32
        self.rows['tasks'].clear()
        self.assertEqual(other.compare(self.raw,self.rows).changed,('services','tasks'))

    def test_reference_contains_no_raw_names_or_digests(self):
        for word in (b'private-startup',b'private-service',b'lab-installation',b'61'*32,b'62'*32,b'63'*32):
            self.assertNotIn(word,self.raw)

    def test_wrong_key_or_installation_refused(self):
        for other in (PersistenceBaseline(b'b'*32,'lab-installation'),
                      PersistenceBaseline(self.key,'other-installation')):
            with self.assertRaises(ValueError):
                other.compare(self.raw,self.rows)

    def test_tampered_reference_refused(self):
        data=json.loads(self.raw)
        data['body']['sources']['startup']='0'*64
        raw=json.dumps(data,sort_keys=True,separators=(',',':')).encode('ascii')
        with self.assertRaises(ValueError):
            self.ref.compare(raw,self.rows)

    def test_incomplete_snapshot_not_empty(self):
        del self.rows['tasks']
        with self.assertRaises(ValueError):
            self.ref.compare(self.raw,self.rows)

    def test_malformed_digest_refused(self):
        self.rows['services']['private-service']=b'wrong'
        with self.assertRaises(ValueError):
            self.ref.create(self.rows)

    def test_deterministic_order_independent(self):
        self.rows['services']['another']=b'z'*32
        first=self.ref.create(self.rows)
        self.rows['services']=dict(reversed(list(self.rows['services'].items())))
        self.assertEqual(self.ref.create(self.rows),first)

    def test_duplicate_fields_refused(self):
        raw=self.raw.replace(b'"schema":1',b'"schema":1,"schema":1')
        with self.assertRaises(ValueError):
            self.ref.compare(raw,self.rows)

    def test_partial_reference_comparison_does_not_treat_omission_as_deletion(self):
        result=self.ref.compare_partial(self.raw,{'services':{}})
        self.assertEqual(result.changed,('services',))
        self.assertEqual(self.ref.compare_partial(self.raw,{'tasks':self.rows['tasks']}).changed,())

    def test_partial_reference_rejects_empty_unknown_or_malformed_sources(self):
        for rows in ({},{'unknown':{}},{'services':{'fixture':b'bad'}}):
            with self.subTest(rows=rows),self.assertRaises(ValueError):
                self.ref.compare_partial(self.raw,rows)
        with self.assertRaises(ValueError):
            self.ref.create({'services':{}})
