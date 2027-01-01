package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"

	"sealr/internal/secretwire"
)

func (s secretScope) verifyHistory(ctx context.Context, fingerprint string, out io.Writer) error {
	if !s.managedKeys {
		return errors.New("device signature verification requires a managed environment")
	}
	fingerprint = strings.ToLower(fingerprint)
	path := s.environmentPath() + "/secret-history"
	expected := make(map[uuid.UUID]uuid.UUID)
	seen := make(map[uuid.UUID]bool)
	var before string
	for {
		var response struct {
			Entries []struct {
				Secret uuid.UUID         `json:"secret_id"`
				Actor  uuid.UUID         `json:"actor_id"`
				Action string            `json:"action"`
				Before *string           `json:"previous_key"`
				After  *string           `json:"current_key"`
				Proof  *secretwire.Proof `json:"device_proof"`
			} `json:"entries"`
			Next string `json:"next_before"`
		}
		query := ""
		if before != "" {
			query = "?before=" + url.QueryEscape(before)
		}
		if _, err := s.api.request(ctx, http.MethodGet, path+query, nil, &response); err != nil {
			return err
		}
		if response.Entries == nil || (before != "" && len(response.Entries) == 0) {
			return errors.New("invalid history page")
		}
		for _, event := range response.Entries {
			proof := event.Proof
			if proof == nil || !proof.Verify() || secretwire.AuthorityFingerprint(proof.Grant.Authority) != fingerprint {
				return errors.New("history contains a missing or invalid device signature")
			}
			op := proof.Operation
			key := event.After
			validShape := false
			switch event.Action {
			case "create":
				validShape = event.Before == nil && event.After != nil && op.Previous == uuid.Nil
			case "update":
				validShape = event.Before != nil && event.After != nil && *event.Before == *event.After && op.Previous != uuid.Nil
			case "delete":
				key = event.Before
				validShape = event.Before != nil && event.After == nil && op.Previous != uuid.Nil && !seen[event.Secret]
			}
			if !validShape || key == nil || *key != op.Key || op.ID == uuid.Nil ||
				op.Project != s.projectID || op.Environment != s.environmentID ||
				op.Secret != event.Secret || op.Action != event.Action || proof.Grant.Device.User != event.Actor ||
				(seen[event.Secret] && expected[event.Secret] != op.ID) {
				return errors.New("history metadata or revision chain failed verification")
			}
			seen[event.Secret] = true
			expected[event.Secret] = op.Previous
			if _, err := fmt.Fprintf(out, "%s\t%s\t%s\t%s\n", op.ID, op.Device, op.Action, op.Key); err != nil {
				return err
			}
		}
		if response.Next == "" {
			break
		}
		if before == response.Next {
			return errors.New("invalid history cursor")
		}
		before = response.Next
	}
	for _, previous := range expected {
		if previous != uuid.Nil {
			return errors.New("history is missing a prior signed revision")
		}
	}
	return nil
}
