"""Tests that CloudShovel only ever cleans up the instances and volumes created by its own run.

Several CloudShovel runs share a region at once (the queue processor runs up to 10 in parallel), so
cleanup must never act on another run's scanner, and must not leave its own duplicator behind.
Only the EC2 client is mocked.

Run from the repo root with:
    PYTHONPATH=src python3 -m unittest discover -s tests
"""
import os
import unittest
from unittest import mock

from cloudshovel.utils import digger
from test_volume_cleanup import EC2TestCase


class RunIdTestCase(EC2TestCase):
    """EC2TestCase with a fixed run ID, as dig() would set at the start of a run."""

    def setUp(self):
        super().setUp()
        run_id_patcher = mock.patch.object(digger, 'run_id', 'run-1234')
        run_id_patcher.start()
        self.addCleanup(run_id_patcher.stop)


class RunTagTests(RunIdTestCase):

    def test_scanner_instance_tags_include_run_id(self):
        self.assertIn({'Key': 'CloudShovelRunId', 'Value': 'run-1234'}, digger.scanner_instance_tags())
        self.assertIn({'Key': 'usage', 'Value': 'whoAMI-filesystem-scanner'}, digger.scanner_instance_tags())

    def test_duplicator_tags_its_volumes_at_creation(self):
        tag_specifications = digger.duplicator_tag_specifications('ami-target')
        tags_by_resource_type = {spec['ResourceType']: spec['Tags'] for spec in tag_specifications}

        self.assertIn({'Key': 'CloudShovelRunId', 'Value': 'run-1234'}, tags_by_resource_type['instance'])
        self.assertIn({'Key': 'usage', 'Value': 'whoAMI-filesystem-duplicator'}, tags_by_resource_type['instance'])
        # Volumes are tagged from creation so a run killed before they reach the scanner still leaves findable volumes
        self.assertIn({'Key': 'CloudShovel', 'Value': 'true'}, tags_by_resource_type['volume'])
        self.assertIn({'Key': 'CloudShovelRunId', 'Value': 'run-1234'}, tags_by_resource_type['volume'])
        self.assertIn({'Key': 'AMI', 'Value': 'ami-target'}, tags_by_resource_type['volume'])

    def test_every_created_resource_is_tagged_with_its_cost_service(self):
        # Cloud Cost Management attributes spend by the Service tag, so scanners, duplicators and their
        # volumes must all carry it or their cost shows up unattributed.
        service_tag = {'Key': 'Service', 'Value': 'cii-cloudshovel'}
        tags_by_resource_type = {spec['ResourceType']: spec['Tags']
                                 for spec in digger.duplicator_tag_specifications('ami-target')}

        self.assertIn(service_tag, digger.scanner_instance_tags())
        self.assertIn(service_tag, tags_by_resource_type['instance'])
        self.assertIn(service_tag, tags_by_resource_type['volume'])

    def test_duplicator_tag_specifications_accept_extra_instance_tags(self):
        extra_tag = {'Key': 'VPC', 'Value': 'isolated-duplicator-vpc'}
        tag_specifications = digger.duplicator_tag_specifications('ami-target', extra_instance_tags=[extra_tag])
        tags_by_resource_type = {spec['ResourceType']: spec['Tags'] for spec in tag_specifications}

        self.assertIn(extra_tag, tags_by_resource_type['instance'])
        self.assertNotIn(extra_tag, tags_by_resource_type['volume'])


class TagBasedCleanupTests(RunIdTestCase):

    def test_fallback_only_finds_scanners_from_this_run(self):
        self.mocked_ec2_client.describe_instances.return_value = {
            'Reservations': [{'Instances': [{'InstanceId': 'i-mine'}]}]
        }

        digger.cleanup('us-east-1')

        filters = self.mocked_ec2_client.describe_instances.call_args.kwargs['Filters']
        self.assertIn({'Name': 'tag:CloudShovelRunId', 'Values': ['run-1234']}, filters)
        self.assertIn({'Name': 'tag:usage', 'Values': ['whoAMI-filesystem-scanner']}, filters)
        self.mocked_ec2_client.terminate_instances.assert_called_once_with(InstanceIds=['i-mine'])

    def test_fallback_does_nothing_without_a_run_id(self):
        # Without a run ID the only possible filter is region-wide, which would kill other runs' scanners
        with mock.patch.object(digger, 'run_id', ''):
            digger.cleanup('us-east-1')

        self.mocked_ec2_client.describe_instances.assert_not_called()
        self.mocked_ec2_client.terminate_instances.assert_not_called()


class DuplicatorCleanupTests(RunIdTestCase):

    def test_terminates_duplicator_before_touching_volumes(self):
        self.mocked_ec2_client.describe_volumes.return_value = {'Volumes': []}

        digger.cleanup_scan_resources('us-east-1', 'i-scanner', ['vol-1'], instance_id_duplicator='i-duplicator')

        self.mocked_ec2_client.terminate_instances.assert_any_call(InstanceIds=['i-duplicator'])
        call_names = self.ec2_call_names()
        self.assertLess(call_names.index('terminate_instances'), call_names.index('describe_volumes'))

    def test_still_cleans_scanner_and_volumes_when_duplicator_termination_fails(self):
        self.mocked_ec2_client.terminate_instances.side_effect = [RuntimeError('terminate failed'), None]
        self.mocked_ec2_client.describe_volumes.return_value = {
            'Volumes': [{'VolumeId': 'vol-1', 'State': 'available'}]
        }

        digger.cleanup_scan_resources('us-east-1', 'i-scanner', ['vol-1'], instance_id_duplicator='i-duplicator')

        self.mocked_ec2_client.terminate_instances.assert_any_call(InstanceIds=['i-scanner'])
        self.mocked_ec2_client.delete_volume.assert_called_once_with(VolumeId='vol-1')

    def test_no_duplicator_termination_when_none_is_pending(self):
        self.mocked_ec2_client.describe_volumes.return_value = {'Volumes': []}

        digger.cleanup_scan_resources('us-east-1', 'i-scanner', ['vol-1'])

        self.mocked_ec2_client.terminate_instances.assert_called_once_with(InstanceIds=['i-scanner'])


class DuplicatorLaunchRetryTests(RunIdTestCase):

    def setUp(self):
        super().setUp()
        # No isolated VPC configured, so the default-VPC launch path is used
        environment_patcher = mock.patch.dict(os.environ, {}, clear=True)
        environment_patcher.start()
        self.addCleanup(environment_patcher.stop)

    def test_terminates_instance_whose_launch_wait_failed_before_retrying(self):
        self.mocked_ec2_client.run_instances.side_effect = [
            {'Instances': [{'InstanceId': 'i-first-attempt'}]},
            {'Instances': [{'InstanceId': 'i-second-attempt'}]},
        ]
        running_waiter = mock.MagicMock(name='instance_running_waiter')
        running_waiter.wait.side_effect = [RuntimeError('Max attempts exceeded'), None]
        self.mocked_ec2_client.get_waiter.return_value = running_waiter

        duplicator = digger.start_instance_with_target_ami(
            {'ImageId': 'ami-target', 'Architecture': 'x86_64'}, 'us-east-1')

        self.assertEqual(duplicator, {'instanceId': 'i-second-attempt', 'ami': 'ami-target'})
        self.mocked_ec2_client.terminate_instances.assert_called_once_with(InstanceIds=['i-first-attempt'])

    def test_launch_tags_instance_and_volumes(self):
        self.mocked_ec2_client.run_instances.return_value = {'Instances': [{'InstanceId': 'i-duplicator'}]}

        digger.start_instance_with_target_ami({'ImageId': 'ami-target', 'Architecture': 'x86_64'}, 'us-east-1')

        tag_specifications = self.mocked_ec2_client.run_instances.call_args.kwargs['TagSpecifications']
        self.assertEqual(sorted(spec['ResourceType'] for spec in tag_specifications), ['instance', 'volume'])


if __name__ == '__main__':
    unittest.main()
