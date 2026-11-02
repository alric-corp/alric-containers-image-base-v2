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

# TF-G1
run "accepts_the_dev_account" {
  command = plan

  assert {
    condition     = data.aws_caller_identity.current.account_id == "712107929769"
    error_message = "The mocked identity is the DEV account."
  }
}

# TF-G2
run "refuses_the_hom_account" {
  command = plan

  override_data {
    target = data.aws_caller_identity.current
    values = {
      account_id = "248908662184"
    }
  }

  expect_failures = [data.aws_caller_identity.current]
}

# TF-G3
run "outputs_name_the_resources" {
  command = plan

  assert {
    condition = jsonencode(output.buckets) == jsonencode({
      records                 = "712107929769-distroless-v2-records-dev"
      conformance             = "712107929769-distroless-v2-conformance-dev"
      conformance_unversioned = "712107929769-distroless-v2-conformance-unversioned-dev"
    })
    error_message = "The buckets output names exactly the three DEV buckets."
  }

  assert {
    condition = jsonencode(output.repositories) == jsonencode({
      conformance = "distroless-v2-conformance"
      image_base = {
        "dotnet10"     = "image-base-dotnet10"
        "dotnet10-dev" = "image-base-dotnet10-dev"
        "go1-25"       = "image-base-go1-25"
        "go1-25-dev"   = "image-base-go1-25-dev"
        "go1-26"       = "image-base-go1-26"
        "go1-26-dev"   = "image-base-go1-26-dev"
        "java21"       = "image-base-java21"
        "java21-dev"   = "image-base-java21-dev"
        "java25"       = "image-base-java25"
        "java25-dev"   = "image-base-java25-dev"
        "nodejs22"     = "image-base-nodejs22"
        "nodejs22-dev" = "image-base-nodejs22-dev"
        "nodejs24"     = "image-base-nodejs24"
        "nodejs24-dev" = "image-base-nodejs24-dev"
        "python3-13"   = "image-base-python3-13"
        "python3-14"   = "image-base-python3-14"
      }
    })
    error_message = "The repositories output names the sixteen image-base repositories and the conformance repository."
  }

  assert {
    condition = jsonencode(output.roles) == jsonencode({
      conformance = "arn:aws:iam::712107929769:role/distroless-v2-dev-conformance"
      operator    = "arn:aws:iam::712107929769:role/itau-github-repo-factory-distroless-v2"
    })
    error_message = "The roles output gives the managed conformance ARN and the nominal ARN of the external operator."
  }
}
