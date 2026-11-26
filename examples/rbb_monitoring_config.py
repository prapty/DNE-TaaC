"""OSS entry point for RBB TC-10/36/90/91 monitoring."""

from taac.testconfigs.routing.factories.qual_rbb.rbb_monitoring_test_config import (
    create_rbb_monitoring_test_config,
)

test_config = create_rbb_monitoring_test_config()
