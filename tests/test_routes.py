import unittest
from unittest.mock import patch
from sentinelforge import routes
from sentinelforge.core import Store,Alert


class Routes(unittest.TestCase):
    def setUp(self):
        self.s=Store(':memory:')
        self.addCleanup(self.s.db.close)
        self.s.baseline()
        self.s.save_alert(Alert('context-rdp','high','private','time',[{'message':'private','record_id':7}]))

    @patch('sentinelforge.routes.HTTPSConnection')
    def test_webhook(self,client):
        client.return_value.getresponse.return_value.status=204
        routes.tick(self.s,dict(SF_ROUTES='webhook',SF_WEBHOOK_URL='https://example.invalid',SF_WEBHOOK_KEY='a'*32))
        args=client.return_value.request.call_args.args
        self.assertNotIn(b'private',args[2])
        self.assertIn('X-SF-Signature',args[3])
        self.assertEqual(self.s.channel_counts('route-webhook'),0)
        with self.assertRaises(ValueError):
            routes.post('slack',{},dict(SF_SLACK_URL='http://example.invalid'))

    @patch('sentinelforge.routes.HTTPSConnection')
    def test_rejection(self,client):
        client.return_value.getresponse.return_value.status=302
        routes.tick(self.s,dict(SF_ROUTES='teams,slack',SF_TEAMS_URL='https://example.invalid',SF_SLACK_URL='https://example.invalid',SF_SLACK_LEVELS='critical'))
        self.assertEqual(dict(self.s.db.execute('SELECT channel,status FROM notification_state')),{'route-teams':'failed','route-slack':'grouped'})

    @patch('sentinelforge.routes.smtplib.SMTP')
    def test_submission(self,client):
        server=client.return_value.__enter__.return_value
        server.docmd.return_value=(235,b'')
        env=dict(SF_SMTP_HOST='example.invalid',SF_SMTP_PORT='587',SF_SMTP_USER='test@example.invalid',SF_SMTP_TO='it@example.invalid',SF_SMTP_OAUTH='mock')
        routes.smtp({'rule.id':'test'},env)
        server.starttls.assert_called_once()
        server.send_message.assert_called_once()
        server.docmd.return_value=(535,b'')
        with self.assertRaises(OSError):
            routes.smtp({'rule.id':'test'},env)

    @patch('sentinelforge.channels.send_text_email')
    def test_minimal_message(self,send):
        from sentinelforge.channels import send_email
        send_email(Alert('internal-account-failures','high','confidential','time',[{'target_username':'confidential','record_id':88}]),{})
        subject,body=send.call_args.args[:2]
        self.assertNotIn('confidential',subject+body)
        self.assertIn('88',body)
