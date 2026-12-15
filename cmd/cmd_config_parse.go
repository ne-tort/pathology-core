package cmd

import (
	"fmt"
	"os"

	"github.com/ne-tort/pathology-core/v2/config"
	hcore "github.com/ne-tort/pathology-core/v2/hcore"
	"github.com/sagernet/sing-box/experimental/libbox"
	"github.com/spf13/cobra"
)

var commandParseOutputPath string

var commandParse = &cobra.Command{
	Use:   "parse [profile]",
	Short: "Parse a profile - a config file or a subscription URL - without building or running it",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		// A wrong flag is a question about the usage; a profile that does not
		// parse is not.
		cmd.SilenceUsage = true
		return parse(args)
	},
}

func init() {
	commandParse.Flags().StringVarP(&configPath, "config", "c", "", "proxy config path or url")
	commandParse.Flags().StringVarP(&commandParseOutputPath, "output", "o", "", "write result to file path instead of stdout")
	addProfileFlags(commandParse)

	mainCommand.AddCommand(commandParse)
}

// parse reads the profile named by -c or as the only argument, as run and
// build take it.
func parse(args []string) error {
	ref, err := profileRef("parse", args)
	if err != nil {
		return err
	}
	ctx := libbox.BaseContext(nil)

	// The parser reports what it dropped on stdout; the config has to be the
	// only thing there.
	var profile hcore.Profile
	var configStr []byte
	err = hcore.QuietStdout(func() error {
		var err error
		if profile, err = hcore.ReadProfile(ctx, ref, &standaloneOptions); err != nil {
			return err
		}
		configStr, err = config.ParseConfigBytes(ctx, &config.ReadOptions{Content: profile.Content, Lenient: !standaloneOptions.Strict}, true, nil, false)
		return err
	})
	if err != nil {
		return err
	}

	if commandParseOutputPath != "" {
		target := outputPath(commandParseOutputPath)
		err = os.WriteFile(target, configStr, 0o644)
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "result successfully written to", target)
	} else {
		os.Stdout.Write(configStr)
	}
	if err := libbox.CheckConfig(string(configStr)); err != nil {
		return fmt.Errorf("config check failed: %w", err)
	}
	return nil
}
