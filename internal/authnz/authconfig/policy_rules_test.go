package authconfig

import (
	"strconv"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"

	"github.com/freifunkMUC/wg-access-server/internal/authnz/authsession"
)

func policyRules(t *testing.T, rules map[string]string) map[string]ruleExpression {
	t.Helper()
	parsed := map[string]ruleExpression{}
	for name, rule := range rules {
		var expression ruleExpression
		// through YAML, the way it arrives from the configuration file
		if err := yaml.Unmarshal([]byte(strconv.Quote(rule)), &expression); err != nil {
			t.Fatalf("the rule of policy %s was not accepted: %v", name, err)
		}
		parsed[name] = expression
	}
	return parsed
}

// Which policies somebody is in is decided by a rule per policy, so they can
// be in several at once - that is the difference to the claim mapping, where
// a name can only carry one value.
func TestPolicyMappingPutsAUserInEveryPolicyThatApplies(t *testing.T) {
	claims := map[string]interface{}{
		"group_membership": []interface{}{"Staff", "Contractors"},
		"email":            "someone@example.com",
	}

	got := &authsession.Claims{}
	if err := evaluatePolicyMapping(got, policyRules(t, map[string]string{
		"contractors": "'Contractors' in group_membership",
		"staff":       "'Staff' in group_membership",
		"guests":      "'Guests' in group_membership",
		"by-email":    "email =~ '@example\\.com$'",
	}), claims); err != nil {
		t.Fatal(err)
	}

	// in order, so that what is stored does not depend on how Go walked a map
	want := []string{"by-email", "contractors", "staff"}
	if policies := got.Values(authsession.PolicyClaim); strings.Join(policies, ",") != strings.Join(want, ",") {
		t.Errorf("policies = %v, want %v", policies, want)
	}
}

// A policy is named by the configuration. A rule that returns a string must
// not be able to name one, or a claim of the provider would decide which
// networks somebody reaches.
func TestPolicyMappingIgnoresRulesThatDoNotSayYes(t *testing.T) {
	claims := map[string]interface{}{"group": "anything", "level": 3.0}

	got := &authsession.Claims{}
	if err := evaluatePolicyMapping(got, policyRules(t, map[string]string{
		"a-string": "'contractors'",
		"a-number": "level",
		"false":    "level > 5",
	}), claims); err != nil {
		t.Fatal(err)
	}

	if policies := got.Values(authsession.PolicyClaim); len(policies) != 0 {
		t.Errorf("policies = %v, want none", policies)
	}
}

// A rule that cannot be evaluated is the operator's mistake, and the message
// has to say which policy it was.
func TestPolicyMappingReportsABrokenRule(t *testing.T) {
	got := &authsession.Claims{}
	err := evaluatePolicyMapping(got, policyRules(t, map[string]string{
		"contractors": "'Contractors' in group_membership",
	}), map[string]interface{}{"group_membership": 7.0})

	if err == nil {
		t.Fatal("a rule over a claim it cannot be worked out with was accepted")
	}
	if !strings.Contains(err.Error(), "contractors") {
		t.Errorf("the error does not name the policy: %v", err)
	}
}

// Identity providers leave out what is empty: somebody who is in no group has
// no 'groups' claim at all. That is no reason to refuse their sign-in, and it
// must not leave them in the policies of their last one: the rule does not
// apply, and the others are still worked out.
func TestARuleOverAClaimThatWasNotSentDoesNotApply(t *testing.T) {
	sent := map[string]interface{}{"email": "someone@example.com"}

	policies := &authsession.Claims{}
	if err := evaluatePolicyMapping(policies, policyRules(t, map[string]string{
		"contractors": "'Contractors' in groups",
		"everybody":   "email =~ '@example\\.com$'",
		// A negated rule must not become a yes because the claim is not
		// there: it would hand out what it guards.
		"not_blocked": "!('Blocked' in groups)",
	}), sent); err != nil {
		t.Fatalf("the sign-in was refused: %v", err)
	}
	if got := policies.Values(authsession.PolicyClaim); len(got) != 1 || got[0] != "everybody" {
		t.Errorf("policies = %v, want only the one whose claim was sent", got)
	}

	claims, err := evaluateClaimMapping(policyRules(t, map[string]string{
		"admin":   "!('Guests' in groups)",
		"access":  "'WireguardAccess' in groups",
		"example": "email =~ '@example\\.com$'",
	}), sent)
	if err != nil {
		t.Fatalf("the sign-in was refused: %v", err)
	}
	if claims.IsAdmin() {
		t.Error("a negated rule over a claim that was not sent made an admin")
	}
	// what accessClaim asks for is not there, so access stays refused
	if claims.Contains("access") {
		t.Error("a rule over a claim that was not sent gave the access claim")
	}
	if !claims.Has("example", "true") {
		t.Errorf("the rule whose claim was sent did not apply: %v", *claims)
	}
}

// Claims and policies live side by side: the admin claim keeps working when
// policies are configured, and the other way round.
func TestPolicyMappingKeepsTheOtherClaims(t *testing.T) {
	claims := map[string]interface{}{"group_membership": []interface{}{"WireguardAdmins", "Staff"}}

	got, err := evaluateClaimMapping(policyRules(t, map[string]string{
		"admin": "'WireguardAdmins' in group_membership",
	}), claims)
	if err != nil {
		t.Fatal(err)
	}
	if err := evaluatePolicyMapping(got, policyRules(t, map[string]string{
		"staff": "'Staff' in group_membership",
	}), claims); err != nil {
		t.Fatal(err)
	}

	if !got.IsAdmin() {
		t.Error("the admin claim was lost")
	}
	if policies := got.Values(authsession.PolicyClaim); len(policies) != 1 || policies[0] != "staff" {
		t.Errorf("policies = %v, want staff", policies)
	}
}
