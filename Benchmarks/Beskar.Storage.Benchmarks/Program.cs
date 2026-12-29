using BenchmarkDotNet.Running;
using Beskar.Storage.Benchmarks;

BenchmarkSwitcher.FromAssembly(typeof(StorageHotPathBenchmarks).Assembly).Run(args);
