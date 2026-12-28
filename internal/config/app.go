package config

import (
	"os"
	"strconv"
)

type App struct {
	ProjectName      string
	AdvancedFeatures bool
	Port             string
	MaxFileSizeMB    int
	MaxTextSizeMB    int
}

func loadApp() App {
	advanced, _ := strconv.ParseBool(os.Getenv("ADVANCED_FEATURES"))
	cfg := App{
		ProjectName:      os.Getenv("PROJECT_NAME"),
		Port:             os.Getenv("PORT"),
		AdvancedFeatures: advanced,
		MaxFileSizeMB:    positiveInt("MAX_FILE_SIZE_MB", 256),
		MaxTextSizeMB:    positiveInt("MAX_TEXT_SIZE_MB", 1),
	}
	if cfg.ProjectName == "" {
		cfg.ProjectName = "Whisper"
	}
	if cfg.Port == "" {
		cfg.Port = "8081"
	}
	return cfg
}

func positiveInt(key string, fallback int) int {
	n, err := strconv.Atoi(os.Getenv(key))
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

type Config struct {
	App     App
	Storage Storage
}

// Load reads a snapshot of the server environment.
func Load() Config {
	return Config{App: loadApp(), Storage: loadStorage()}
}
