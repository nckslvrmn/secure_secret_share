package config_test

import (
	"testing"

	"github.com/nckslvrmn/whisper/internal/config"
)

func TestLoadAppConfig_Defaults(t *testing.T) {
	t.Setenv("PROJECT_NAME", "")
	t.Setenv("ADVANCED_FEATURES", "")
	t.Setenv("PORT", "")

	cfg := config.Load().App

	if cfg.ProjectName != "Whisper" {
		t.Errorf("ProjectName = %q, want %q", cfg.ProjectName, "Whisper")
	}
	if cfg.AdvancedFeatures {
		t.Error("AdvancedFeatures should default to false")
	}
	if cfg.Port != "8081" {
		t.Errorf("Port = %q, want %q", cfg.Port, "8081")
	}
}

func TestLoadAppConfig_ProjectNameOverride(t *testing.T) {
	t.Setenv("PROJECT_NAME", "TestVault")

	cfg := config.Load().App
	if cfg.ProjectName != "TestVault" {
		t.Errorf("ProjectName = %q, want TestVault", cfg.ProjectName)
	}
}

func TestLoadAppConfig_AdvancedFeaturesTrue(t *testing.T) {
	t.Setenv("ADVANCED_FEATURES", "true")

	cfg := config.Load().App
	if !cfg.AdvancedFeatures {
		t.Error("AdvancedFeatures should be true when env var is 'true'")
	}
}

func TestLoadAppConfig_AdvancedFeatures_1(t *testing.T) {
	t.Setenv("ADVANCED_FEATURES", "1")

	cfg := config.Load().App
	if !cfg.AdvancedFeatures {
		t.Error("AdvancedFeatures should be true when env var is '1'")
	}
}

func TestLoadAppConfig_AdvancedFeaturesFalse(t *testing.T) {
	t.Setenv("ADVANCED_FEATURES", "false")

	cfg := config.Load().App
	if cfg.AdvancedFeatures {
		t.Error("AdvancedFeatures should be false when env var is 'false'")
	}
}

func TestLoadAppConfig_AdvancedFeaturesInvalid(t *testing.T) {
	t.Setenv("ADVANCED_FEATURES", "notabool")

	cfg := config.Load().App
	if cfg.AdvancedFeatures {
		t.Error("AdvancedFeatures should remain false for invalid value")
	}
}

func TestLoadAppConfig_PortOverride(t *testing.T) {
	t.Setenv("PORT", "9090")

	cfg := config.Load().App
	if cfg.Port != "9090" {
		t.Errorf("Port = %q, want 9090", cfg.Port)
	}
}

func TestLoadSizeLimits(t *testing.T) {
	t.Setenv("MAX_FILE_SIZE_MB", "12")
	t.Setenv("MAX_TEXT_SIZE_MB", "3")
	first := config.Load().App
	t.Setenv("MAX_FILE_SIZE_MB", "-1")
	t.Setenv("MAX_TEXT_SIZE_MB", "invalid")
	second := config.Load().App
	if first.MaxFileSizeMB != 12 || first.MaxTextSizeMB != 3 || second.MaxFileSizeMB != 256 || second.MaxTextSizeMB != 1 {
		t.Fatalf("unexpected size limits: %+v then %+v", first, second)
	}
}
