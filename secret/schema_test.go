// Copyright Mia srl
// SPDX-License-Identifier: AGPL-3.0-only or Commercial

package secret

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

type schemaNode struct {
	Schema               string                `json:"$schema"`
	ID                   string                `json:"$id"`
	Ref                  string                `json:"$ref"`
	Title                string                `json:"title"`
	Description          string                `json:"description"`
	Type                 string                `json:"type"`
	Const                string                `json:"const"`
	Enum                 []string              `json:"enum"`
	OneOf                []schemaNode          `json:"oneOf"`
	Properties           map[string]schemaNode `json:"properties"`
	Required             []string              `json:"required"`
	AdditionalProperties *bool                 `json:"additionalProperties"`
	Defs                 map[string]schemaNode `json:"$defs"`
}

func TestSchemaFile(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "docs", "secret.schema.json"))
	require.NoError(t, err)

	var schema schemaNode
	require.NoError(t, json.Unmarshal(data, &schema))

	require.Equal(t, "https://json-schema.org/draft/2020-12/schema", schema.Schema)
	require.NotEmpty(t, schema.ID)
	require.NotEmpty(t, schema.Title)
	require.NotEmpty(t, schema.Description)

	encoding, ok := schema.Defs[fieldEncoding]
	require.True(t, ok)
	require.Equal(t, "string", encoding.Type)
	require.Equal(t, []string{string(EncodingBase64)}, encoding.Enum)

	require.Len(t, schema.OneOf, 3)
	plain, env, file := schema.OneOf[0], schema.OneOf[1], schema.OneOf[2]

	require.Equal(t, "string", plain.Type)

	tests := []struct {
		name       string
		node       schemaNode
		secretType SecretType
		required   []string
		properties []string
	}{
		{
			name:       "env",
			node:       env,
			secretType: SecretTypeEnv,
			required:   []string{fieldType, fieldKey},
			properties: []string{fieldType, fieldKey, fieldEncoding},
		},
		{
			name:       "file",
			node:       file,
			secretType: SecretTypeFile,
			required:   []string{fieldType, fieldPath},
			properties: []string{fieldType, fieldPath, fieldKey, fieldEncoding},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, "object", test.node.Type)
			require.NotEmpty(t, test.node.Description)
			require.ElementsMatch(t, test.required, test.node.Required)
			require.NotNil(t, test.node.AdditionalProperties)
			require.False(t, *test.node.AdditionalProperties, "reference objects are closed")

			names := make([]string, 0, len(test.node.Properties))
			for name := range test.node.Properties {
				names = append(names, name)
			}
			require.ElementsMatch(t, test.properties, names)
			require.Equal(t, string(test.secretType), test.node.Properties[fieldType].Const)
			require.Equal(t, "#/$defs/encoding", test.node.Properties[fieldEncoding].Ref)
		})
	}
}

// TestSchemaMatchesRef checks that the objects the schema describes are the ones Ref accepts.
func TestSchemaMatchesRef(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "docs", "secret.schema.json"))
	require.NoError(t, err)

	var schema schemaNode
	require.NoError(t, json.Unmarshal(data, &schema))

	for _, node := range schema.OneOf[1:] {
		object := map[string]string{}
		for name, property := range node.Properties {
			switch {
			case property.Const != "":
				object[name] = property.Const
			case property.Ref != "":
				object[name] = string(EncodingBase64)
			default:
				object[name] = "example"
			}
		}
		input, err := json.Marshal(object)
		require.NoError(t, err)

		var ref Ref
		require.NoError(t, json.Unmarshal(input, &ref), "every property of the %s schema is accepted", node.Title)

		object["unknown"] = "example"
		input, err = json.Marshal(object)
		require.NoError(t, err)
		require.Error(t, json.Unmarshal(input, &ref), "unknown keys are rejected as the %s schema does", node.Title)
	}
}
