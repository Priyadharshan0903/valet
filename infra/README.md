# Deploy Valet to AWS

Terraform for one owner's Valet: KMS key, DynamoDB tables, Lambda, HTTP API on
`api.<domain>`, alarms and a budget alert. Nothing here runs by itself. CI only
checks the files, without AWS credentials.

You need an AWS account, a domain whose DNS you can edit, Terraform 1.10 or
newer, Go and the AWS CLI.

## Cost

The KMS key costs about $1 a month. Everything else is billed per use and stays
close to zero for one person. A mail warns you when the account's monthly cost
passes 80% of $15, or is forecast to pass $15.

## First deploy

**1. Sign in with your AWS profile.**

```sh
export AWS_PROFILE=<your profile>
aws sts get-caller-identity     # check that this is the right account
```

**2. Make a private bucket for Terraform's state.** Only once. Pick a name that
nobody else has.

```sh
BUCKET=<your state bucket>
aws s3api create-bucket --bucket $BUCKET --region ap-south-1 \
  --create-bucket-configuration LocationConstraint=ap-south-1
aws s3api put-bucket-versioning --bucket $BUCKET \
  --versioning-configuration Status=Enabled
aws s3api put-public-access-block --bucket $BUCKET --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

The state holds account IDs and names, but no secret values: `valetctl` stores
those later, straight into Valet.

**3. Set your domain and mail address.**

```sh
cd infra
cp terraform.tfvars.example terraform.tfvars    # then edit it
terraform init -backend-config=bucket=$BUCKET -backend-config=region=ap-south-1
```

**4. Get the certificate.** AWS wants proof that the domain is yours.

```sh
make -C .. build-lambda
terraform apply -target=aws_acm_certificate.api
terraform output certificate_record
```

Add that CNAME record at your DNS provider.

**5. Review the plan, then deploy.** Read it before you say yes. Terraform waits
in the middle until AWS has seen the DNS record, which can take some minutes.

```sh
terraform plan -out=plan
terraform apply plan
terraform output api_record
```

Add that second CNAME record too, and click the link in the mail from AWS so the
alarms can reach you.

## Smoke test

```sh
export VALET_URL=https://api.<domain>
curl $VALET_URL/healthz                  # {"status":"ok"}
curl -i $VALET_URL/cli/admin/secrets     # 403: no AWS identity
valetctl secret list                     # works, signed with your AWS profile
valetctl secret set GITHUB_TOKEN --host api.github.com
valetctl client create laptop --secrets GITHUB_TOKEN
valetctl run -- sh -c 'curl -s https://api.github.com/user -H "Authorization: Bearer $GITHUB_TOKEN"'
valetctl audit tail
```

If `valetctl` gets `AWS refused the request`, the profile lacks
`execute-api:Invoke`, or Valet runs in another region than `ap-south-1`. In that
case set `VALET_AWS_REGION`.

## Turn on the dashboard login

1. On GitHub, make an OAuth app with the homepage `https://app.<domain>` and the
   callback URL `https://api.<domain>/auth/github/callback`, and generate a client
   secret.
2. Store the secret in Parameter Store. `read` keeps it out of your shell history:

   ```sh
   read -rs SECRET
   aws ssm put-parameter --region ap-south-1 --type SecureString \
     --name /valet/github-client-secret --value "$SECRET"
   unset SECRET
   ```
3. Set `github_client_id` and `github_owner_id` in `terraform.tfvars`, then plan and
   apply. Your numeric ID is in `https://api.github.com/users/<your name>`.

To change the secret later, run `put-parameter` with `--overwrite`. The next login
uses it.

## Get a message when a request waits for you

This is optional. It uses [ntfy](https://ntfy.sh), which needs no account.

1. Make a topic that nobody can guess, such as `valet-` and the output of
   `openssl rand -hex 16`. Subscribe to it in the ntfy app on your phone.
2. Store its address in Parameter Store, because it works like a password:

   ```sh
   read -rs URL   # paste https://ntfy.sh/<topic>
   aws ssm put-parameter --region ap-south-1 --type SecureString --name /valet/ntfy-url --value "$URL"
   unset URL
   ```
3. Set `approval_alerts = true` in `terraform.tfvars`, then plan and apply.

## Put the dashboard online

GitHub Pages serves it from this repository. Do the first two steps in this order,
so that nobody else can claim the name in between.

1. In the repository's Settings, Pages: set the source to GitHub Actions and the
   custom domain to `app.<domain>`.
2. At your DNS provider, add a CNAME record from `app` to `<your GitHub name>.github.io`.
   When GitHub has checked it, turn on "Enforce HTTPS".
3. In Settings, Secrets and variables, Actions, Variables, set
   `VITE_USE_MOCK` to `false` and `VITE_API_URL` to `https://api.<domain>`.
4. Run the `web` workflow from the Actions tab.
5. Sign in, start any change, and add your first passkey with the code from
   `valetctl admin passkey-enroll`.

Until step 3 the site shows made-up data and talks to nothing.

## Update

```sh
# in the root of the repository
make build-lambda
cd infra && terraform plan -out=plan && terraform apply plan
```

## Roll back

Build and apply the last good version. The data stays as it is.

```sh
# in the root of the repository
git switch --detach <last good commit>
make build-lambda
cd infra && terraform plan -out=plan && terraform apply plan
```

### Bring back data

`valet_secrets`, `valet_clients` and `valet_admin` can go back to any second of the
last 35 days. AWS restores into a new table, and Valet keeps using the old one, so
copy the good records over. Do one step at a time, and stop if a command fails:
until step 5 nothing is lost, and you can repeat any step.

1. Stop Valet, so that nothing changes while you work. The region is `ap-south-1`,
   unless you set another one in `terraform.tfvars`.

   ```sh
   export AWS_REGION=<region>
   aws lambda put-function-concurrency --function-name valet --reserved-concurrent-executions 0
   ```

2. Restore next to the real table, to a time such as `2027-01-31T10:00:00Z`. This can
   take a while. If `wait` gives up, run it again.

   ```sh
   aws dynamodb restore-table-to-point-in-time --source-table-name valet_secrets \
     --target-table-name valet_secrets_restored --restore-date-time <time in UTC>
   aws dynamodb wait table-exists --table-name valet_secrets_restored
   ```

3. For each record that is wrong, look at the old one and copy it back. Secret values
   in `item.json` are encrypted.

   ```sh
   aws dynamodb get-item --table-name valet_secrets_restored \
     --key '{"name": {"S": "GITHUB_TOKEN"}}' --query Item > item.json
   cat item.json
   aws dynamodb put-item --table-name valet_secrets --item file://item.json
   ```

   The key of `valet_clients` is `client_id`, and the one of `valet_admin` is `id`. A
   client that you bring back can be active again although you revoked it later, or
   have an older scope. So check `status` and the scope in `item.json`, and correct
   them before `put-item`, while Valet is still stopped.

4. Start Valet again, and check that it works.

   ```sh
   aws lambda delete-function-concurrency --function-name valet
   ```

5. Only then delete the copy.

   ```sh
   aws dynamodb delete-table --table-name valet_secrets_restored
   ```

## Tear down

> This deletes every secret for good. Rotate or revoke the real keys at their
> providers first.

```sh
terraform apply -var deletion_protection=false
terraform destroy
```

AWS keeps the KMS key for 30 more days. Until then you can cancel its deletion.
The state bucket and the DNS records are yours to delete.

## What protects what

| Part | Protection |
|---|---|
| `/cli/admin/*` | The gateway checks your AWS identity (IAM), and Valet checks that it did |
| `/admin/*` | Valet checks your GitHub login, the exact origin of the dashboard and a CSRF token. Changes, except revoking and narrowing a client, also need a passkey |
| `/v1/*` | Valet checks the client's token and DPoP proof |
| KMS key | Only Valet's role can decrypt, and only with the context `app=valet` |
| Lambda role | Only the DynamoDB calls listed per table in `tables.json`, its own log group and the Parameter Store values that you stored |
| Default `execute-api` address | Off, so the custom domain is the only way in |
| Gateway logs | No headers, query strings or bodies |

`tables.json` holds the keys of every table. A Go test compares it with the code.
