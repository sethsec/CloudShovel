"""Tests for how digger runs the unique-file/malware step on the scanner over SSM. Only AWS is mocked.

Run from the repo root with:
    PYTHONPATH=src python3 -m unittest discover -s tests
"""
import unittest

from cloudshovel.utils import digger
from test_volume_cleanup import EC2TestCase


class UniqueFilesCommandTests(EC2TestCase):
    # EC2TestCase's mocked client is returned for every service, so here it stands in for SSM

    def test_sets_an_explicit_ssm_execution_timeout(self):
        # Without executionTimeout, AWS-RunShellScript kills the command at its 1-hour default
        digger.execute_unique_files_processing_script('i-scanner', 'ami-target', 'us-east-1')

        parameters = self.mocked_ec2_client.send_command.call_args.kwargs['Parameters']
        self.assertEqual(parameters['executionTimeout'], [str(digger.UNIQUE_FILES_COMMAND_TIMEOUT_SECONDS)])
        self.assertGreater(digger.UNIQUE_FILES_COMMAND_TIMEOUT_SECONDS, 3600)

    def test_waits_at_least_as_long_as_the_command_may_run(self):
        digger.execute_unique_files_processing_script('i-scanner', 'ami-target', 'us-east-1')

        waiter = self.mocked_ec2_client.get_waiter.return_value
        waiter_config = waiter.wait.call_args.kwargs['WaiterConfig']
        self.assertGreaterEqual(waiter_config['Delay'] * waiter_config['MaxAttempts'],
                                digger.UNIQUE_FILES_COMMAND_TIMEOUT_SECONDS)

    def test_timeout_fits_inside_the_queue_processors_cap(self):
        # The queue processor kills a whole CloudShovel run after 4 hours; this step must leave room for the rest
        self.assertLessEqual(digger.UNIQUE_FILES_COMMAND_TIMEOUT_SECONDS, 3 * 60 * 60)


if __name__ == '__main__':
    unittest.main()
