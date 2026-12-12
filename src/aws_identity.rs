//! Parse configured IAM role ARNs and bind them to STS caller identities.

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AwsRoleArn {
    pub partition: String,
    pub account: String,
    pub role_name: String,
}

impl AwsRoleArn {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        let fields: Vec<_> = value.splitn(6, ':').collect();
        if fields.len() != 6
            || fields[0] != "arn"
            || !matches!(fields[1], "aws" | "aws-us-gov" | "aws-cn")
            || fields[2] != "iam"
            || !fields[3].is_empty()
            || fields[4].len() != 12
            || !fields[4].bytes().all(|b| b.is_ascii_digit())
            || value.len() > 2048
        {
            return Err("workload identity requires an exact supported IAM role ARN");
        }
        let path = fields[5]
            .strip_prefix("role/")
            .ok_or("AWS identity must select an IAM role")?;
        if path.split('/').any(|s| {
            s.is_empty()
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b))
        }) {
            return Err("invalid IAM role path");
        }
        let role_name = path.rsplit('/').next().unwrap_or_default();
        if role_name.is_empty() || role_name.len() > 64 {
            return Err("invalid IAM role name");
        }
        Ok(Self {
            partition: fields[1].into(),
            account: fields[4].into(),
            role_name: role_name.into(),
        })
    }

    /// STS removes an IAM role's path from the assumed-role ARN. Role names are
    /// unique in an account, so compare partition, account, and full role name.
    pub fn matches_caller(&self, account: &str, arn: &str, user_id: &str) -> bool {
        let prefix = format!(
            "arn:{}:sts::{}:assumed-role/{}/",
            self.partition, self.account, self.role_name
        );
        let Some(session) = arn.strip_prefix(&prefix) else {
            return false;
        };
        account == self.account
            && !session.is_empty()
            && !session.contains('/')
            && user_id
                .split_once(':')
                .is_some_and(|(id, user_session)| !id.is_empty() && user_session == session)
    }

    pub fn endpoint_suffix(&self, region: &str) -> Result<&'static str, &'static str> {
        if region.is_empty()
            || region.len() > 64
            || !region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("invalid AWS workload identity region");
        }
        match self.partition.as_str() {
            "aws-cn" if region.starts_with("cn-") => Ok("amazonaws.com.cn"),
            "aws-us-gov" if region.starts_with("us-gov-") => Ok("amazonaws.com"),
            "aws" if !region.starts_with("cn-") && !region.starts_with("us-gov-") => {
                Ok("amazonaws.com")
            }
            _ => Err("AWS identity partition does not match the configured region"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caller_identity_is_bound_to_exact_account_partition_and_role() {
        let role = AwsRoleArn::parse("arn:aws:iam::123456789012:role/team/reader").unwrap();
        assert!(role.matches_caller(
            "123456789012",
            "arn:aws:sts::123456789012:assumed-role/reader/session",
            "AROA123:session"
        ));
        for (account, arn, id) in [
            (
                "999999999999",
                "arn:aws:sts::123456789012:assumed-role/reader/session",
                "AROA:session",
            ),
            (
                "123456789012",
                "arn:aws-cn:sts::123456789012:assumed-role/reader/session",
                "AROA:session",
            ),
            (
                "123456789012",
                "arn:aws:sts::123456789012:assumed-role/reader-other/session",
                "AROA:session",
            ),
            (
                "123456789012",
                "arn:aws:iam::123456789012:role/reader",
                "AROA:session",
            ),
            (
                "123456789012",
                "arn:aws:sts::123456789012:assumed-role/reader/session",
                "AROA:other",
            ),
        ] {
            assert!(!role.matches_caller(account, arn, id));
        }
    }

    #[test]
    fn endpoint_suffix_is_bound_to_the_role_partition() {
        for (partition, region, suffix) in [
            ("aws", "us-east-1", "amazonaws.com"),
            ("aws-us-gov", "us-gov-west-1", "amazonaws.com"),
            ("aws-cn", "cn-north-1", "amazonaws.com.cn"),
        ] {
            let role = AwsRoleArn::parse(&format!("arn:{partition}:iam::123456789012:role/reader"))
                .unwrap();
            assert_eq!(role.endpoint_suffix(region), Ok(suffix));
            for other in [
                "us-east-1",
                "us-gov-west-1",
                "cn-north-1",
                "us-east-1.evil",
                "",
                "US-1",
            ] {
                if other != region {
                    assert!(role.endpoint_suffix(other).is_err());
                }
            }
        }
        for bad in [
            "arn:aws:iam::123:role/reader",
            "arn:aws:iam::123456789012:user/reader",
            "arn:aws:iam::123456789012:role/a//b",
            "arn:aws:iam::123456789012:role/a/invalid role",
        ] {
            assert!(AwsRoleArn::parse(bad).is_err());
        }
    }
}
