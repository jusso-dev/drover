using Xunit;

namespace Drover.Core.Tests;

/// <summary>There is one console for the whole process, so tests that read it run on their own: other tests print to it too.</summary>
[CollectionDefinition("ConsoleCapture", DisableParallelization = true)]
public sealed class ConsoleCaptureCollection;
