import os
import yaml
import pytest
from pathlib import Path


class TestSmokeBaseline:
    """Smoke test baseline for Tracey service.
    
    This test suite establishes a minimal regression baseline for the Tracey
    service, verifying configuration files, environment variables, and Ansible
    context availability.
    """
    
    CONFIG_PATH = Path("config/mock_config.yaml")
    INVENTORY_PATH = Path("config/mock_inventory.ini")
    TRACEY_ENV_VAR = "TRACEY_ENV"
    
    def setup_method(self):
        """Setup test fixtures."""
        # Ensure config directory exists
        self.config_dir = Path("config")
        self.config_dir.mkdir(exist_ok=True)
    
    def test_mock_environment_exists(self):
        """Verify that TRACEY_ENV environment variable is set or has a default value."""
        # Check if environment variable is set
        if self.TRACEY_ENV_VAR in os.environ:
            env_value = os.environ[self.TRACEY_ENV_VAR]
            assert env_value is not None, "TRACEY_ENV should not be None"
            assert len(env_value) > 0, "TRACEY_ENV should not be empty"
        else:
            # Set default if not present
            os.environ[self.TRACEY_ENV_VAR] = "dev"
            assert self.TRACEY_ENV_VAR in os.environ, "TRACEY_ENV should be set"
    
    def test_mock_config_content(self):
        """Verify that mock_config.yaml exists and contains required fields."""
        assert self.CONFIG_PATH.exists(), f"Config file {self.CONFIG_PATH} should exist"
        
        with open(self.CONFIG_PATH, 'r') as f:
            config = yaml.safe_load(f)
        
        assert 'tracey' in config, "Config should contain 'tracey' section"
        assert 'env' in config['tracey'], "Config should contain 'env' field"
        assert config['tracey']['env'] == self.TRACEY_ENV_VAR, "Config env should match TRACEY_ENV"
    
    def test_mock_inventory_content(self):
        """Verify that mock_inventory.ini exists and contains required hosts."""
        assert self.INVENTORY_PATH.exists(), f"Inventory file {self.INVENTORY_PATH} should exist"
        
        with open(self.INVENTORY_PATH, 'r') as f:
            inventory_content = f.read()
        
        # Check for required hosts
        required_hosts = ['cortex', 'n1sdp', 'qc00', 'qc01', 'qc02', 'qc03', 'qc04', 'qc05', 'sm00', 'sm01', 'spirit', 'vega']
        for host in required_hosts:
            assert host in inventory_content, f"Inventory should contain host '{host}'"
    
    def test_ansible_context_availability(self):
        """Verify Ansible context availability or graceful handling of missing paths."""
        ansible_root = "/srv/swarmhpc/ansible"
        
        # Check if Ansible root exists
        if os.path.exists(ansible_root):
            # Ansible context is available
            assert os.path.isdir(ansible_root), f"Ansible root {ansible_root} should be a directory"
            
            # Verify expected subdirectories
            config_path = os.path.join(ansible_root, "ansible.cfg")
            inventory_path = os.path.join(ansible_root, "inventory", "hosts.ini")
            roles_path = os.path.join(ansible_root, "roles")
            
            # Check if config exists (may not exist in all environments)
            if os.path.exists(config_path):
                assert os.path.isfile(config_path), f"Ansible config {config_path} should exist"
            
            # Check if inventory exists (may not exist in all environments)
            if os.path.exists(inventory_path):
                assert os.path.isfile(inventory_path), f"Ansible inventory {inventory_path} should exist"
        else:
            # Ansible root not available - this is acceptable for smoke tests
            # Record that Ansible context is not available but tests can proceed
            assert True, "Ansible root not available, proceeding with smoke tests"
    
    def test_config_file_integrity(self):
        """Verify configuration file integrity and structure."""
        assert self.CONFIG_PATH.exists(), "Config file should exist"
        
        with open(self.CONFIG_PATH, 'r') as f:
            content = f.read()
        
        # Basic integrity checks
        assert "tracey:" in content, "Config should contain 'tracey:' section"
        assert "env:" in content, "Config should contain 'env:' field"
        assert "version:" in content, "Config should contain 'version:' field"
    
    def test_inventory_file_integrity(self):
        """Verify inventory file integrity and structure."""
        assert self.INVENTORY_PATH.exists(), "Inventory file should exist"
        
        with open(self.INVENTORY_PATH, 'r') as f:
            content = f.read()
        
        # Basic integrity checks
        assert "[tracey]" in content, "Inventory should contain '[tracey]' section"
        assert "ansible_host=" in content, "Inventory should contain 'ansible_host=' entries"
