package proxy

import "errors"

// errUnreadableInfo means a Bedrock backend answered a ping with a pong whose
// server-info string could not be parsed.
var errUnreadableInfo = errors.New("proxy: unreadable bedrock server info")
