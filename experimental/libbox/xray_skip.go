package libbox

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	xraycore "github.com/xtls/xray-core/core"
	xrayserial "github.com/xtls/xray-core/infra/conf/serial"
)

// VPN4TV: one server that xray-core does not take (a REALITY key that does not
// parse, a transport of a newer version) used to end the start of the whole
// bridge and with it of the VPN. Such a server is left out together with its
// inbound: the port then answers nothing, sing-box marks the server dead and
// goes past it. Its inbound has to go too — a rule that names a missing outbound
// sends the traffic through the first one, another server.

// newXrayInstance creates the instance for a bridge configuration, without the
// servers xray refuses. An error means that nothing is left, or that the
// trouble is not in a server.
func newXrayInstance(configJSON string) (*xraycore.Instance, error) {
	instance, err := buildXrayInstance(configJSON)
	if err == nil {
		return instance, nil
	}
	reduced, skipped, reduceErr := withoutRefusedXrayServers(configJSON, func(single string) error {
		candidate, candidateErr := buildXrayInstance(single)
		if candidateErr != nil {
			return candidateErr
		}
		return candidate.Close()
	})
	if reduceErr != nil {
		return nil, err
	}
	instance, reducedErr := buildXrayInstance(reduced)
	if reducedErr != nil {
		return nil, err
	}
	for _, line := range skipped {
		xrayServerLeftOut("server left out: " + line)
	}
	return instance, nil
}

func buildXrayInstance(configJSON string) (*xraycore.Instance, error) {
	config, err := xrayserial.DecodeJSONConfig(strings.NewReader(configJSON))
	if err != nil {
		return nil, err
	}
	built, err := config.Build()
	if err != nil {
		return nil, err
	}
	return xraycore.New(built)
}

var errNoXrayServerLeft = errors.New("no server left")

// withoutRefusedXrayServers tries every outbound on its own and returns the
// configuration without those refused, their routing rules and the inbounds of
// these rules, and a line for each server left out.
func withoutRefusedXrayServers(configJSON string, try func(single string) error) (string, []string, error) {
	var root map[string]any
	decoder := json.NewDecoder(bytes.NewReader([]byte(configJSON)))
	decoder.UseNumber()
	if err := decoder.Decode(&root); err != nil {
		return "", nil, err
	}
	outbounds, _ := root["outbounds"].([]any)
	var (
		kept    []any
		refused []string
		skipped []string
		servers int
	)
	for _, value := range outbounds {
		outbound, isObject := value.(map[string]any)
		if !isObject {
			return "", nil, errors.New("unexpected outbound")
		}
		protocol, _ := outbound["protocol"].(string)
		switch strings.ToLower(protocol) {
		case "freedom", "blackhole", "dns", "loopback":
			kept = append(kept, value)
			continue
		}
		single, err := json.Marshal(map[string]any{"outbounds": []any{value}})
		if err != nil {
			return "", nil, err
		}
		if err = try(string(single)); err != nil {
			tag, _ := outbound["tag"].(string)
			refused = append(refused, tag)
			skipped = append(skipped, fmt.Sprintf("%s: %v", tag, err))
			continue
		}
		servers++
		kept = append(kept, value)
	}
	if len(refused) == 0 {
		return "", nil, errors.New("every server is accepted")
	}
	if servers == 0 {
		return "", nil, errNoXrayServerLeft
	}
	root["outbounds"] = kept
	var inboundTags []string
	if routing, isObject := root["routing"].(map[string]any); isObject {
		rules, _ := routing["rules"].([]any)
		routing["rules"] = slices.DeleteFunc(rules, func(value any) bool {
			rule, isRule := value.(map[string]any)
			if !isRule {
				return false
			}
			target, _ := rule["outboundTag"].(string)
			if !slices.Contains(refused, target) {
				return false
			}
			inboundTags = append(inboundTags, stringList(rule["inboundTag"])...)
			return true
		})
	}
	inbounds, _ := root["inbounds"].([]any)
	root["inbounds"] = slices.DeleteFunc(inbounds, func(value any) bool {
		inbound, isObject := value.(map[string]any)
		if !isObject {
			return false
		}
		tag, _ := inbound["tag"].(string)
		return slices.Contains(inboundTags, tag)
	})
	reduced, err := json.Marshal(root)
	if err != nil {
		return "", nil, err
	}
	return string(reduced), skipped, nil
}

// stringList reads a field xray takes both as a string and as a list.
func stringList(value any) []string {
	switch typed := value.(type) {
	case string:
		return []string{typed}
	case []any:
		var list []string
		for _, item := range typed {
			if text, isString := item.(string); isString {
				list = append(list, text)
			}
		}
		return list
	default:
		return nil
	}
}
