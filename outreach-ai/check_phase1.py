"""Phase 1 contract and least-privilege regression tests. No real services."""
import copy
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
import app
import check_requests
import check_secure
import check_team


class Intake(check_requests.Requests):
    def test_concurrent_retries_create_one_record(self):
        import client_requests
        with ThreadPoolExecutor(max_workers=2) as pool:
            responses=list(pool.map(lambda _:client_requests.receive(copy.deepcopy(check_requests.EXAMPLE)),range(2)))
        self.assertEqual(sorted(status for _,status in responses),[200,201])
        with app.db() as c:
            self.assertEqual(c.execute('SELECT COUNT(*) FROM client_requests').fetchone()[0],1)

    def test_phone_only_and_wide_phone(self):
        data=copy.deepcopy(check_requests.EXAMPLE)
        data['request']['contact'].update(email='',phone='+27 (0) 61 515 6856 extension 1234')
        self.assertEqual(self.deliver(data).status_code,201)

    def test_changed_id_reuse_conflicts_and_original_survives(self):
        self.assertEqual(self.deliver(check_requests.EXAMPLE).status_code,201)
        changed=copy.deepcopy(check_requests.EXAMPLE)
        changed['request']['destination']['city']='Different destination'
        self.assertEqual(self.deliver(changed).status_code,409)
        ack=self.deliver(check_requests.EXAMPLE)
        self.assertEqual(ack.status_code,200)
        self.assertEqual(ack.json['id'],check_requests.EXAMPLE['request']['id'])
        self.assertEqual(ack.json['ref'],check_requests.EXAMPLE['request']['ref'])
        self.assertTrue(ack.json['duplicate'])

    def test_tombstone_has_explicit_negative_acknowledgement(self):
        self.deliver({'type':'request.deleted','request':{'id':check_requests.EXAMPLE['request']['id']}})
        reply=self.deliver(check_requests.EXAMPLE)
        self.assertEqual(reply.status_code,410)
        self.assertFalse(reply.json['accepted'])


class Permissions(unittest.TestCase):
    post=check_secure.Security.post
    enroll=check_secure.Security.enroll
    switch=check_team.Team.switch
    join=check_team.Team.join

    def setUp(self):
        check_secure.Security.setUp(self)
        self.enroll()
        self.owner=self.client,self.headers
        fake=patch('secure.wa.verify_registration_response')
        self.register=fake.start();self.addCleanup(fake.stop)
        self.register.return_value.credential_public_key=b'test'
        self.register.return_value.sign_count=0

    def staff(self,role):
        reply=self.post('security/invite',name='Sam',role=role)
        self.assertEqual(reply.status_code,200)
        return self.join(reply.json['secret'].split('#invite=')[1],b'sam')

    def test_readonly_cannot_write_or_see_owner_settings(self):
        self.staff('readonly')
        data=self.client.get('/api/state',base_url='https://example.com').json
        self.assertEqual(set(data),{'role','requests'})
        self.assertEqual(data['role'],'readonly')
        for path in ('api/request-status','api/intake-key','api/compose','api/mailboxes','security/invite','security/new-password','security/staff-role','security/codes'):
            self.assertEqual(self.post(path,name='Other',id='x',handling='closed').status_code,403,path)
        for path in ('/ai','/api/chat','/api/ai/status'):
            self.assertEqual(self.client.get(path,base_url='https://example.com').status_code,403,path)
        self.assertNotIn('smtpForm',self.client.get('/',base_url='https://example.com').text)
        own=self.post('security/list').json
        self.assertFalse(own['owner']);self.assertEqual(own['events'],[])
        self.assertTrue(all(s['person']=='Sam' for s in own['sessions']))

    def test_operations_can_handle_enquiries_but_not_administer(self):
        with app.db() as c:
            c.execute("INSERT INTO client_requests(id,received,payload) VALUES('job',1,'{}')")
        staff=self.staff('operations')
        self.assertEqual(self.post('api/request-status',id='job',handling='contacted').status_code,200)
        self.assertEqual(self.post('security/invite',name='Other').status_code,403)
        self.assertEqual(self.post('api/intake-key').status_code,403)
        self.switch(self.owner)
        self.assertEqual(self.post('security/staff-role',name='Sam',role='admin').status_code,400)
        self.assertEqual(self.post('security/staff-role',name='Sam',role='readonly').status_code,200)
        self.switch(staff)
        self.assertEqual(self.post('api/request-status',id='job',handling='closed').status_code,401)

    def test_named_staff_have_full_control_by_default(self):
        reply=self.post('security/invite',name='Sam')
        self.join(reply.json['secret'].split('#invite=')[1],b'sam')
        self.assertTrue(self.post('security/list').json['owner'])
        self.assertIn('smtpForm',self.client.get('/',base_url='https://example.com').text)
        self.assertEqual(self.post('api/intake-key').status_code,200)
        self.assertEqual(self.post('security/invite',name='Ana').status_code,200)
        self.assertEqual(self.post('security/codes').status_code,403)  # Recovery belongs to the main owner.

    def test_existing_staff_get_full_control_once(self):
        staff=self.staff('readonly')
        role=lambda:self.client.get('/api/state',base_url='https://example.com').json['role']
        self.assertEqual(role(),'readonly')
        with app.db() as c:
            c.execute("INSERT INTO users(email,role,keyhash) VALUES('old@example.com','readonly','x')")
            c.execute("DELETE FROM security_migrations WHERE name='staff-full-control-v1'")
        check_secure.s.build()
        with app.db() as c:
            self.assertEqual({r[0] for t in ('users','staff_access') for r in c.execute('SELECT role FROM '+t)},{'owner'})
            c.execute("UPDATE staff_access SET role='readonly'")
        check_secure.s.build()
        with app.db() as c:
            self.assertEqual(c.execute('SELECT role FROM staff_access').fetchone()[0],'readonly')

    def test_staff_cannot_revoke_owner_session(self):
        owner_session=self.post('security/list').json['current']
        self.staff('readonly')
        self.assertEqual(self.post('security/revoke',id=owner_session).status_code,200)
        self.switch(self.owner)
        self.assertEqual(self.post('security/list').status_code,200)

    def test_restart_preserves_roles_and_owner_recovery(self):
        self.staff('operations')
        check_secure.s.build()
        with app.db() as c:
            self.assertEqual(c.execute("SELECT role FROM staff_access WHERE person='Sam'").fetchone()[0],'operations')
            self.assertEqual(c.execute("SELECT role FROM users WHERE email='owner@example.com'").fetchone()[0],'owner')
            self.assertTrue(c.execute('SELECT hash FROM team_login').fetchone()[0])  # The team sign-in survives restarts.
