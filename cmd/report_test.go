package cmd

import (
	"context"

	"github.com/wuvikr-go/cert-deploy/internal/cert"
	"github.com/wuvikr-go/cert-deploy/internal/deploy"
)

// fakeProvider 用于报告层测试的目标
type fakeProvider struct {
	typ  string
	key  string
	desc string
}

func (p fakeProvider) Type() string { return p.typ }
func (p fakeProvider) Key() string  { return p.key }
func (p fakeProvider) Describe() string {
	return p.desc
}

func (p fakeProvider) Apply(ctx context.Context, b *cert.Bundle) (string, error) {
	return "", nil
}

func (p fakeProvider) Verify(ctx context.Context, b *cert.Bundle) (string, error) {
	return "", nil
}

var _ deploy.Provider = fakeProvider{}
