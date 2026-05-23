// Package authentik is a thin REST client for the Authentik core API. It is
// shared by the auth package (resolving a user's groups at login) and the sync
// package (listing group members). Only the endpoints this system needs are
// implemented.
package authentik

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/iedon/netpass/internal/config"
)

type Client struct {
	base     string // e.g. https://id.iedon.com/api/v3
	token    string
	pageSize int
	http     *http.Client
}

func New(cfg config.Authentik) *Client {
	return &Client{
		base:     strings.TrimRight(cfg.BasePath, "/"),
		token:    cfg.Token,
		pageSize: cfg.PageSize,
		http:     &http.Client{Timeout: time.Duration(cfg.RequestTimeoutSec) * time.Second},
	}
}

// user mirrors the fields this system consumes from /core/users/.
type user struct {
	Username  string `json:"username"`
	Pk        int    `json:"pk"`
	IsActive  bool   `json:"is_active"`
	GroupsObj []struct {
		Name string `json:"name"`
	} `json:"groups_obj"`
}

type usersResponse struct {
	Pagination struct {
		Next       int `json:"next"`
		Count      int `json:"count"`
		TotalPages int `json:"total_pages"`
	} `json:"pagination"`
	Results []user `json:"results"`
}

func (c *Client) getUsers(ctx context.Context, q url.Values) (*usersResponse, error) {
	u := c.base + "/core/users/?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("authentik GET %s: status %d", q.Encode(), resp.StatusCode)
	}
	var out usersResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("authentik decode: %w", err)
	}
	return &out, nil
}

// Verify performs a lightweight authenticated call to confirm reachability and
// token validity. Intended for startup fail-fast.
func (c *Client) Verify(ctx context.Context) error {
	q := url.Values{}
	q.Set("page_size", "1")
	_, err := c.getUsers(ctx, q)
	return err
}

// UserGroups returns the group names of the user with the exact username.
// Returns (nil, nil) if no such user exists.
func (c *Client) UserGroups(ctx context.Context, username string) ([]string, error) {
	q := url.Values{}
	q.Set("username", username)
	q.Set("page_size", "50")
	resp, err := c.getUsers(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, u := range resp.Results {
		if strings.EqualFold(u.Username, username) {
			groups := make([]string, 0, len(u.GroupsObj))
			for _, g := range u.GroupsObj {
				groups = append(groups, g.Name)
			}
			return groups, nil
		}
	}
	return nil, nil
}

// UsernamesInGroups returns the deduplicated set of usernames that belong to
// any of the given groups. The returned map is a set keyed by username.
func (c *Client) UsernamesInGroups(ctx context.Context, groups []string) (map[string]struct{}, error) {
	set := make(map[string]struct{})
	size := c.pageSize
	if size <= 0 {
		size = 100
	}
	for _, group := range groups {
		page := 1
		for {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			q := url.Values{}
			q.Set("groups_by_name", group)
			q.Set("page", strconv.Itoa(page))
			q.Set("page_size", strconv.Itoa(size))
			resp, err := c.getUsers(ctx, q)
			if err != nil {
				return nil, err
			}
			for _, u := range resp.Results {
				set[u.Username] = struct{}{}
			}
			if resp.Pagination.Next == 0 || resp.Pagination.Next == page || len(resp.Results) == 0 {
				break
			}
			page = resp.Pagination.Next
		}
	}
	return set, nil
}
