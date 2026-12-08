import Foundation

// App extensions start in NSExtensionMain, which loads the principal class
// named in Info.plist. SwiftPM builds an executable, so call it from main.
@_silgen_name("NSExtensionMain")
func NSExtensionMain(_ argc: Int32, _ argv: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> Int32

exit(NSExtensionMain(CommandLine.argc, CommandLine.unsafeArgv))
