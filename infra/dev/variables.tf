# The DEV root takes no input variables. The managed conformance role, the only
# consumer of var.trusted_principal_arns, was removed with amendment 632c82b: the
# operator role is external and single, so this root creates and trusts no IAM.
