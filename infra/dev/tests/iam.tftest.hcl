# Offline only: the AWS provider is mocked and every run is a plan (CL-10 section 7.2).
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "712107929769"
    }
  }
}

# Fictitious principal: never a real identity (CL-10 section 7.2).
variables {
  trusted_principal_arns = {
    conformance = ["arn:aws:iam::712107929769:user/test-kiro-agent"]
  }
}

# TF-I1. The external operator role has no resource or module call in this root; its
# normative documents are checked by PY-15 to PY-18.
run "roles_match_the_contract" {
  command = plan

  assert {
    condition = (
      module.conformance_role.name == "distroless-v2-dev-conformance" &&
      module.conformance_role.settings.max_session_duration == 3600 &&
      module.conformance_role.settings.permissions_boundary == null &&
      module.conformance_role.settings.path == "/"
    )
    error_message = "The managed conformance role has the D-A4 name, one-hour sessions, no permissions boundary and path /."
  }

  assert {
    condition = (
      module.conformance_role.settings.inline_policy_name == "distroless-v2-dev-conformance" &&
      module.conformance_role.settings.inline_policy_role == "distroless-v2-dev-conformance" &&
      jsonencode(module.conformance_role.settings.exclusive_policy_names) == jsonencode(["distroless-v2-dev-conformance"]) &&
      length(module.conformance_role.settings.exclusive_policy_arns) == 0
    )
    error_message = "Exactly one inline policy named like the role, enforced as exclusive, and no managed policy."
  }

  assert {
    condition     = jsondecode(module.conformance_role.settings.assume_role_policy) == jsondecode(file("${path.module}/tests/expected/conformance-trust-policy.json"))
    error_message = "The conformance trust is exactly the fixture of CL-10 section 4.6."
  }

  assert {
    condition     = jsondecode(module.conformance_role.settings.permission_policy) == jsondecode(file("${path.module}/tests/expected/conformance-permission-policy.json"))
    error_message = "The conformance permissions are exactly the fixture of CL-10 section 4.8."
  }

  assert {
    condition = anytrue([
      for statement in jsondecode(module.conformance_role.settings.permission_policy).Statement : (
        statement.Sid == "AbsentConformanceRepositoryRead" &&
        statement.Action == ["ecr:BatchGetImage", "ecr:DescribeImages", "ecr:DescribeRepositories"] &&
        statement.Resource == ["arn:aws:ecr:us-east-1:712107929769:repository/distroless-v2-conformance-absent"]
      )
    ])
    error_message = "The reserved absent repository receives exactly the three reads of the G8 alignment."
  }

  assert {
    condition = alltrue(flatten([
      for document in [module.conformance_role.settings.permission_policy, module.conformance_role.settings.assume_role_policy] : [
        for statement in jsondecode(document).Statement : [
          for action in statement.Action : !strcontains(action, "*") && action != "ecr:ListImageReferrers"
        ]
      ]
    ]))
    error_message = "No action contains a wildcard, and ecr:ListImageReferrers, which is not an IAM action, never appears."
  }

  assert {
    condition = module.conformance_role.settings.tags == tomap({
      ManagedBy   = "Terraform"
      Repository  = "alric-corp/alric-containers-image-base-v2"
      Root        = "infra/dev"
      Environment = "DEV"
      Purpose     = "conformance"
    })
    error_message = "The conformance role carries the base tags and Purpose conformance."
  }
}

# TF-I2
run "refuses_a_wildcard_principal" {
  command = plan

  variables {
    trusted_principal_arns = {
      conformance = ["arn:aws:iam::712107929769:user/*"]
    }
  }

  expect_failures = [var.trusted_principal_arns]
}

# TF-I3
run "refuses_the_account_root" {
  command = plan

  variables {
    trusted_principal_arns = {
      conformance = ["arn:aws:iam::712107929769:root"]
    }
  }

  expect_failures = [var.trusted_principal_arns]
}

# TF-I4
run "refuses_another_account" {
  command = plan

  variables {
    trusted_principal_arns = {
      conformance = ["arn:aws:iam::248908662184:user/test-kiro-agent"]
    }
  }

  expect_failures = [var.trusted_principal_arns]
}

# TF-I5
run "refuses_an_empty_list" {
  command = plan

  variables {
    trusted_principal_arns = {
      conformance = []
    }
  }

  expect_failures = [var.trusted_principal_arns]
}

# TF-I6
run "refuses_a_repeated_principal" {
  command = plan

  variables {
    trusted_principal_arns = {
      conformance = ["arn:aws:iam::712107929769:user/test-kiro-agent", "arn:aws:iam::712107929769:user/test-kiro-agent"]
    }
  }

  expect_failures = [var.trusted_principal_arns]
}

# TF-I7
run "refuses_an_identity_center_role" {
  command = plan

  variables {
    trusted_principal_arns = {
      conformance = ["arn:aws:iam::712107929769:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Developer_0123456789abcdef"]
    }
  }

  expect_failures = [var.trusted_principal_arns]
}

# TF-I8
run "refuses_a_role_of_this_foundation" {
  command = plan

  variables {
    trusted_principal_arns = {
      conformance = ["arn:aws:iam::712107929769:role/distroless-v2-dev-conformance"]
    }
  }

  expect_failures = [var.trusted_principal_arns]
}

# TF-I9
run "refuses_another_partition" {
  command = plan

  variables {
    trusted_principal_arns = {
      conformance = ["arn:aws-us-gov:iam::712107929769:user/test-kiro-agent"]
    }
  }

  expect_failures = [var.trusted_principal_arns]
}

# TF-I10. The external operator alone: its name does not start with distroless-v2-,
# so only the exact-ARN exclusion of CL-10 section 6.3 can refuse it.
run "refuses_the_external_operator" {
  command = plan

  variables {
    trusted_principal_arns = {
      conformance = ["arn:aws:iam::712107929769:role/itau-github-repo-factory-distroless-v2"]
    }
  }

  expect_failures = [var.trusted_principal_arns]
}
