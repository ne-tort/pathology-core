package cmd

import (
	hcore "github.com/ne-tort/pathology-core/v2/hcore"
	"github.com/sagernet/sing-box/experimental/libbox"

	"github.com/spf13/cobra"
)

var hcommandRun = &cobra.Command{
	Use:   "run [profile]",
	Short: "Run a profile - a config file or a subscription URL - as a local proxy",
	Args:  cobra.MaximumNArgs(1),
	RunE:  runCommand,
}

func init() {
	addHConfigFlags(hcommandRun)
	addStandaloneFlags(hcommandRun)

	mainCommand.AddCommand(hcommandRun)
}

func runCommand(cmd *cobra.Command, args []string) error {
	// A wrong flag is a question about the usage; a profile that does not run
	// is not.
	cmd.SilenceUsage = true
	configPath, err := profileRef("run", args)
	if err != nil {
		return err
	}
	ctx := libbox.BaseContext(nil)
	return hcore.RunStandalone(ctx, clientSettingPath, configPath, *standaloneConfigOptions(), &standaloneOptions)
}
