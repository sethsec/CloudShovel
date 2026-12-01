"""Tests for how digger cleans up the scanner instance and the EBS volumes copied from the target AMI.

The EC2 client is the only thing mocked: every test checks which EC2 API calls digger makes and in what order.

Run from the repo root with:
    PYTHONPATH=src python3 -m unittest discover -s tests
"""
import unittest
from unittest import mock

from cloudshovel.utils import digger


class EC2TestCase(unittest.TestCase):
    """Points digger's module-level boto3 session at a mocked EC2 client for each test."""

    def setUp(self):
        self.mocked_ec2_client = mock.MagicMock(name='ec2')
        mocked_boto3_session = mock.MagicMock(name='boto3_session')
        mocked_boto3_session.client.return_value = self.mocked_ec2_client
        session_patcher = mock.patch.object(digger, 'boto3_session', mocked_boto3_session)
        session_patcher.start()
        self.addCleanup(session_patcher.stop)

    def ec2_call_names(self):
        """Names of the EC2 API methods called so far, in call order (waiters show up as get_waiter)."""
        return [method_call[0] for method_call in self.mocked_ec2_client.method_calls]


class EnableDeleteOnTerminationTests(EC2TestCase):

    def test_sets_delete_on_termination_for_every_attached_device(self):
        digger.enable_delete_on_termination(self.mocked_ec2_client, 'i-scanner', ['/dev/sdf', '/dev/sdg'])

        self.assertEqual(
            self.mocked_ec2_client.modify_instance_attribute.call_args_list,
            [
                mock.call(InstanceId='i-scanner',
                          BlockDeviceMappings=[{'DeviceName': '/dev/sdf', 'Ebs': {'DeleteOnTermination': True}}]),
                mock.call(InstanceId='i-scanner',
                          BlockDeviceMappings=[{'DeviceName': '/dev/sdg', 'Ebs': {'DeleteOnTermination': True}}]),
            ],
        )

    def test_failure_is_raised_instead_of_swallowed(self):
        # If the flag can't be set, the volumes would leak whenever the run is killed, so the scan must fail loudly
        self.mocked_ec2_client.modify_instance_attribute.side_effect = RuntimeError('AccessDenied')

        with self.assertRaises(RuntimeError):
            digger.enable_delete_on_termination(self.mocked_ec2_client, 'i-scanner', ['/dev/sdf'])


class CleanupScanResourcesTests(EC2TestCase):

    def test_terminates_scanner_and_waits_before_touching_volumes(self):
        self.mocked_ec2_client.describe_volumes.return_value = {'Volumes': []}

        digger.cleanup_scan_resources('us-east-1', 'i-scanner', ['vol-1'])

        call_names = self.ec2_call_names()
        self.assertEqual(call_names[0], 'terminate_instances')
        self.assertEqual(self.mocked_ec2_client.terminate_instances.call_args, mock.call(InstanceIds=['i-scanner']))
        self.mocked_ec2_client.get_waiter.assert_any_call('instance_terminated')
        first_volume_call_index = call_names.index('describe_volumes')
        termination_wait_index = call_names.index('get_waiter')
        self.assertLess(termination_wait_index, first_volume_call_index)

    def test_still_deletes_volumes_when_scanner_termination_fails(self):
        self.mocked_ec2_client.terminate_instances.side_effect = RuntimeError('terminate failed')
        self.mocked_ec2_client.describe_volumes.return_value = {
            'Volumes': [{'VolumeId': 'vol-1', 'State': 'available'}]
        }

        digger.cleanup_scan_resources('us-east-1', 'i-scanner', ['vol-1'])

        self.mocked_ec2_client.delete_volume.assert_called_once_with(VolumeId='vol-1')

    def test_deletes_volumes_when_no_scanner_was_launched(self):
        # Target instance was launched and its volumes detached, but the scanner never came up
        self.mocked_ec2_client.describe_instances.return_value = {'Reservations': []}
        self.mocked_ec2_client.describe_volumes.return_value = {
            'Volumes': [{'VolumeId': 'vol-1', 'State': 'available'}]
        }

        digger.cleanup_scan_resources('us-east-1', None, ['vol-1'])

        self.mocked_ec2_client.terminate_instances.assert_not_called()
        self.mocked_ec2_client.delete_volume.assert_called_once_with(VolumeId='vol-1')

    def test_skips_volume_deletion_when_no_volumes_were_recorded(self):
        digger.cleanup_scan_resources('us-east-1', 'i-scanner', [])

        self.mocked_ec2_client.describe_volumes.assert_not_called()
        self.mocked_ec2_client.delete_volume.assert_not_called()


class DeleteVolumesTests(EC2TestCase):

    def test_skips_volumes_already_deleted_with_the_scanner(self):
        # vol-1 was deleted along with the scanner (DeleteOnTermination), vol-2 is still around
        self.mocked_ec2_client.describe_volumes.return_value = {
            'Volumes': [{'VolumeId': 'vol-2', 'State': 'available'}]
        }

        digger.delete_volumes(['vol-1', 'vol-2'], 'us-east-1')

        # A filter (rather than VolumeIds=) is used so a missing volume doesn't raise InvalidVolume.NotFound
        self.mocked_ec2_client.describe_volumes.assert_called_once_with(
            Filters=[{'Name': 'volume-id', 'Values': ['vol-1', 'vol-2']}]
        )
        self.mocked_ec2_client.detach_volume.assert_not_called()
        self.mocked_ec2_client.delete_volume.assert_called_once_with(VolumeId='vol-2')

    def test_does_nothing_when_every_volume_is_already_gone(self):
        self.mocked_ec2_client.describe_volumes.return_value = {'Volumes': []}

        digger.delete_volumes(['vol-1'], 'us-east-1')

        self.mocked_ec2_client.detach_volume.assert_not_called()
        self.mocked_ec2_client.delete_volume.assert_not_called()

    def test_detaches_in_use_volumes_then_deletes_them(self):
        self.mocked_ec2_client.describe_volumes.return_value = {
            'Volumes': [{'VolumeId': 'vol-1', 'State': 'in-use'}]
        }

        digger.delete_volumes(['vol-1'], 'us-east-1')

        self.mocked_ec2_client.detach_volume.assert_called_once_with(VolumeId='vol-1')
        self.mocked_ec2_client.get_waiter.assert_any_call('volume_available')
        self.mocked_ec2_client.delete_volume.assert_called_once_with(VolumeId='vol-1')
        call_names = self.ec2_call_names()
        self.assertLess(call_names.index('detach_volume'), call_names.index('delete_volume'))

    def test_leaves_volumes_that_are_already_being_deleted(self):
        self.mocked_ec2_client.describe_volumes.return_value = {
            'Volumes': [{'VolumeId': 'vol-1', 'State': 'deleting'}]
        }

        digger.delete_volumes(['vol-1'], 'us-east-1')

        self.mocked_ec2_client.detach_volume.assert_not_called()
        self.mocked_ec2_client.delete_volume.assert_not_called()


if __name__ == '__main__':
    unittest.main()
