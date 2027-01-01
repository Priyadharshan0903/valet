package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
)

// defaultRegion is where infra/ deploys Valet. The region is part of the
// signature, so it must be the one of the API, not the profile's own default.
const defaultRegion = "ap-south-1"

// signer adds a login to a request whose body is given.
type signer func(ctx context.Context, req *http.Request, body []byte) error

// sigV4 signs with the owner's AWS profile. API Gateway checks the signature
// before Valet sees the request.
func sigV4(region string) signer {
	return func(ctx context.Context, req *http.Request, body []byte) error {
		cfg, err := awsconfig.LoadDefaultConfig(ctx)
		if err != nil {
			return errors.New("cannot read the AWS profile: check AWS_PROFILE")
		}
		creds, err := cfg.Credentials.Retrieve(ctx)
		if err != nil {
			return errors.New("there are no AWS credentials: set AWS_PROFILE, or sign in with aws sso login")
		}
		return signRequest(ctx, req, body, creds, region, time.Now())
	}
}

func signRequest(ctx context.Context, req *http.Request, body []byte, creds aws.Credentials, region string, now time.Time) error {
	sum := sha256.Sum256(body)
	return v4.NewSigner().SignHTTP(ctx, creds, req, hex.EncodeToString(sum[:]), "execute-api", region, now)
}
