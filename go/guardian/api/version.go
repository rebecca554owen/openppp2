// Copyright : Copyright (C) 2017 ~ 2035 SupersocksR ORG. All rights reserved.
// Description: Guardian daemon build version, injected at link time.
package api

// Version is the guardian daemon build version. build-go-guardian.yml injects
// it with -ldflags "-X ppp/guardian/api.Version=<value>"; the non-empty default
// keeps /api/v1/status readable if the link flag ever misses.
var Version = "unknown"
