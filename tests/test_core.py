import os,unittest
os.environ.setdefault('NETVYRA_PASSWORD','unit-test-password-only')
from server import redact,analyse,tls_probe
class Tests(unittest.TestCase):
 def test_redact(self):
  self.assertNotIn('abc',redact('hostname x\nusername admin privilege 15 password 7 abc'))
 def test_analysis(self):
  self.assertEqual(analyse('encapsulation dot1Q 20\nip dhcp pool VLAN20')['vlans'],[20])
 def test_private_only(self):
  for ip in ('127.0.0.1','8.8.8.8','169.254.1.1'):
   with self.assertRaises(ValueError):tls_probe(ip,443)
if __name__=='__main__':unittest.main()
